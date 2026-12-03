use std::net::IpAddr;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{children, descendants, location, text, Rule};
use super::package::{declaration_names, local_names, package_alias, File};
use crate::analyzers::framework_checks::grpc_target::remote_tcp_endpoint;

const LIBXML2: &str = "github.com/lestrrat-go/libxml2/parser";
const TELNET: &str = "github.com/reiver/go-telnet";
const FTP: &str = "github.com/jlaffaye/ftp";

pub(in crate::analyzers::framework_checks) const PPROF_RULE: Rule = Rule {
    id: "go-pprof-non-loopback-default-mux",
    category: "security",
    subcategories: &["network.service-exposure"],
    title: "Go profiling handlers use a listener outside loopback",
    message: "Importing net/http/pprof registers profiling handlers on the default mux. Use a dedicated loopback listener for diagnostics or restrict access to the profiling routes.",
    reference: "https://pkg.go.dev/net/http/pprof",
};

pub(in crate::analyzers::framework_checks) const SSH_RULE: Rule = Rule {
    id: "go-ssh-host-key-verification-disabled",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Go SSH client accepts an unverified server host key",
    message: "Use a known-hosts verifier or a trusted fixed host key so the client checks the server's identity.",
    reference: "https://pkg.go.dev/golang.org/x/crypto/ssh#InsecureIgnoreHostKey",
};

pub(in crate::analyzers::framework_checks) const TEMP_RULE: Rule = Rule {
    id: "go-predictable-shared-temp-file",
    category: "security",
    subcategories: &["filesystem.temporary-files"],
    title: "Go creates or overwrites a predictable file in a shared temporary directory",
    message: "Use os.CreateTemp for a unique temporary file, or create the file inside a private directory returned by os.MkdirTemp.",
    reference: "https://pkg.go.dev/os#CreateTemp",
};

pub(in crate::analyzers::framework_checks) const LIBXML2_ENTITY_SUBSTITUTION: Rule = Rule {
    id: "go-libxml2-explicit-entity-substitution",
    category: "security",
    subcategories: &["xml.external-entities"],
    title: "Go libxml2 parser explicitly enables XML entity substitution",
    message: "Leave entity substitution disabled when parsing untrusted XML. Use a separate parser with explicit resource restrictions if trusted documents require it.",
    reference: "https://pkg.go.dev/github.com/lestrrat-go/libxml2/parser#Option",
};

pub(in crate::analyzers::framework_checks) const TELNET_CLEARTEXT: Rule = Rule {
    id: "go-telnet-cleartext-request",
    category: "security",
    subcategories: &["transport.cleartext"],
    title: "Go Telnet opens a cleartext connection to a remote endpoint",
    message: "Use an encrypted protocol. If the service requires Telnet, use TLS with server certificate and hostname verification.",
    reference: "https://pkg.go.dev/github.com/reiver/go-telnet#DialToAndCallTLS",
};

pub(in crate::analyzers::framework_checks) const FTP_CLEARTEXT: Rule = Rule {
    id: "go-ftp-cleartext-connection",
    category: "security",
    subcategories: &["transport.cleartext"],
    title: "Go FTP opens a cleartext connection to a remote endpoint",
    message: "Use SFTP or configure FTPS with server identity verification.",
    reference: "https://pkg.go.dev/github.com/jlaffaye/ftp#Dial",
};

pub(super) fn findings(file: &File) -> Vec<AgentFinding> {
    let source = &file.source;
    let ssh = package_alias(file, "golang.org/x/crypto/ssh", "ssh");
    let os = package_alias(file, "os", "os");
    let ioutil = package_alias(file, "io/ioutil", "ioutil");
    let parsed = !file.root().has_error();
    let xml = parsed
        .then(|| package_alias(file, LIBXML2, "parser"))
        .flatten();
    let telnet = parsed
        .then(|| package_alias(file, TELNET, "telnet"))
        .flatten();
    let ftp = parsed.then(|| package_alias(file, FTP, "ftp")).flatten();
    let pprof = descendants(file.root())
        .filter(|node| node.kind() == "import_spec")
        .filter_map(|node| node.child_by_field_name("path"))
        .find(|path| text(*path, source).trim_matches(['"', '`']) == "net/http/pprof");
    let http = pprof.and_then(|_| package_alias(file, "net/http", "http"));
    if [ssh, http, os, ioutil, xml, telnet, ftp]
        .into_iter()
        .all(|alias| alias.is_none())
    {
        return Vec::new();
    }

    let mut findings = Vec::new();
    for item in children(file.root()).filter(|item| {
        matches!(
            item.kind(),
            "function_declaration" | "method_declaration" | "var_declaration"
        )
    }) {
        let mut locals = local_names(item, source);
        locals.extend(
            declaration_names(item)
                .into_iter()
                .map(|name| text(name, source)),
        );
        for call in descendants(item).filter(|node| node.kind() == "call_expression") {
            let Some((package, member)) = call
                .child_by_field_name("function")
                .and_then(|callee| selector(callee, source))
            else {
                continue;
            };
            if locals.contains(package) {
                continue;
            }
            let mut arguments = call
                .child_by_field_name("arguments")
                .into_iter()
                .flat_map(children)
                .filter(|node| node.kind() != "comment");
            let at_call = || location(&file.path, call, source);
            match member {
                "New" if xml == Some(package) => {
                    let Some(option) = arguments.next() else {
                        continue;
                    };
                    if selector(option, source) == Some((package, "XMLParseNoEnt"))
                        && arguments.next().is_none()
                    {
                        findings.push(bound_finding(
                            file,
                            call,
                            option,
                            LIBXML2,
                            &LIBXML2_ENTITY_SUBSTITUTION,
                            "XML entity substitution option",
                            "CWE-611",
                        ));
                    }
                }
                "DialToAndCall" if telnet == Some(package) => {
                    let Some(address) = arguments.next().filter(|node| {
                        string(*node, source).is_some_and(|address| remote_tcp_endpoint(&address))
                    }) else {
                        continue;
                    };
                    if arguments.next().is_some() && arguments.next().is_none() {
                        findings.push(bound_finding(
                            file,
                            call,
                            address,
                            TELNET,
                            &TELNET_CLEARTEXT,
                            "Remote Telnet address",
                            "CWE-319",
                        ));
                    }
                }
                "Connect" | "Dial" | "DialTimeout" if ftp == Some(package) => {
                    let Some(address) = arguments.next().filter(|node| {
                        string(*node, source).is_some_and(|address| {
                            address.rsplit_once(':').is_some_and(|(host, _)| {
                                !host.contains(':') || host.starts_with('[')
                            }) && remote_tcp_endpoint(&address)
                        })
                    }) else {
                        continue;
                    };
                    let plain = match member {
                        "Connect" => arguments.next().is_none(),
                        "Dial" => {
                            arguments.all(|option| ftp_timeout_option(option, package, source))
                        }
                        _ => {
                            arguments.next().is_some_and(duration_expression)
                                && arguments.next().is_none()
                        }
                    };
                    if plain {
                        findings.push(bound_finding(
                            file,
                            call,
                            address,
                            FTP,
                            &FTP_CLEARTEXT,
                            "Remote FTP address",
                            "CWE-319",
                        ));
                    }
                }
                "InsecureIgnoreHostKey" if ssh == Some(package) && arguments.next().is_none() => {
                    findings.push(SSH_RULE.finding(at_call(), Vec::new()));
                }
                "ListenAndServe" | "ListenAndServeTLS" if http == Some(package) => {
                    let Some(addr) = arguments.next().and_then(|node| string(node, source)) else {
                        continue;
                    };
                    let handler = arguments.nth(if member == "ListenAndServeTLS" { 2 } else { 0 });
                    let default_mux = handler.is_some_and(|node| {
                        node.kind() == "nil"
                            || selector(node, source) == Some((package, "DefaultServeMux"))
                    });
                    if let Some(import) = pprof.filter(|_| default_mux && non_loopback(&addr)) {
                        findings.push(
                            PPROF_RULE
                                .finding(at_call(), vec![location(&file.path, import, source)]),
                        );
                    }
                }
                "Create" | "WriteFile"
                    if os == Some(package)
                        || (member == "WriteFile" && ioutil == Some(package)) =>
                {
                    if let Some(path) = arguments.next().filter(|node| {
                        string(*node, source).is_some_and(|path| shared_temp_child(&path))
                    }) {
                        findings.push(
                            TEMP_RULE.finding(location(&file.path, path, source), vec![at_call()]),
                        );
                    }
                }
                _ => {}
            }
        }
    }
    findings
}

fn ftp_timeout_option(option: Node<'_>, package: &str, source: &str) -> bool {
    if option.kind() != "call_expression"
        || option
            .child_by_field_name("function")
            .and_then(|callee| selector(callee, source))
            != Some((package, "DialWithTimeout"))
    {
        return false;
    }
    let Some(list) = option.child_by_field_name("arguments") else {
        return false;
    };
    let mut args = children(list).filter(|node| !node.is_extra());
    args.next().is_some_and(duration_expression) && args.next().is_none()
}

fn duration_expression(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "int_literal"
            | "identifier"
            | "selector_expression"
            | "binary_expression"
            | "call_expression"
    )
}

fn bound_finding(
    file: &File,
    call: Node<'_>,
    argument: Node<'_>,
    package: &str,
    rule: &Rule,
    argument_label: &str,
    cwe: &str,
) -> AgentFinding {
    let source = &file.source;
    let mut site = location(&file.path, call, source);
    site.snippet = rule.title.into();
    let mut evidence = location(&file.path, argument, source);
    evidence.snippet = argument_label.into();
    let mut related = vec![evidence];
    if let Some(import) = descendants(file.root()).find(|node| {
        node.kind() == "import_spec"
            && node
                .child_by_field_name("path")
                .is_some_and(|path| text(path, source).trim_matches(['"', '`']) == package)
    }) {
        related.push(location(&file.path, import, source));
    }
    let mut finding = rule.finding(site, related);
    if let Some(meta) = &mut finding.meta {
        meta.insert("cwe".into(), serde_json::json!([cwe]));
    }
    finding
}

pub(super) fn selector<'s>(node: Node<'_>, source: &'s str) -> Option<(&'s str, &'s str)> {
    if node.kind() != "selector_expression" {
        return None;
    }
    let operand = node.child_by_field_name("operand")?;
    let field = node.child_by_field_name("field")?;
    (operand.kind() == "identifier").then(|| (text(operand, source), text(field, source)))
}

pub(super) fn string(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "interpreted_string_literal" => serde_json::from_str(text(node, source)).ok(),
        "raw_string_literal" => Some(text(node, source).trim_matches('`').to_owned()),
        _ => None,
    }
}

fn non_loopback(addr: &str) -> bool {
    if addr.is_empty() {
        return true;
    }
    let Some((host, port)) = addr.rsplit_once(':') else {
        return false;
    };
    if !matches!(port, "http" | "https") && port.parse::<u16>().is_err() {
        return false;
    }
    if host.is_empty() {
        return true;
    }
    let host = match host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
    {
        Some(ipv6) if ipv6.contains(':') => ipv6,
        _ if host.contains(':') => return false,
        _ => host,
    };
    host.parse::<IpAddr>().is_ok_and(|ip| {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            _ => ip,
        };
        !ip.is_loopback()
    })
}

fn shared_temp_child(path: &str) -> bool {
    ["/tmp/", "/var/tmp/"].iter().any(|prefix| {
        path.strip_prefix(prefix).is_some_and(|name| {
            !name.is_empty() && !matches!(name, "." | "..") && !name.contains(['/', '\0'])
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn checks_bound_libxml2_options_and_remote_telnet_calls() {
        let workspace = tempfile::tempdir().unwrap();
        let path = "calls.go";
        let source = r#"package calls
import (
    configxml "github.com/lestrrat-go/libxml2/parser"
    tel "github.com/reiver/go-telnet"
)
func configure(site string, option configxml.Option, runner tel.Caller) {
    _ = configxml.New(configxml.XMLParseNoEnt)
    _ = configxml.New()
    _ = configxml.New(option)
    _ = configxml.New(configxml.XMLParseNoNet)
    _ = tel.DialToAndCall("device.example:23", runner)
    _ = tel.DialToAndCall("127.0.0.1:23", runner)
    _ = tel.DialToAndCall("255.255.255.255:23", runner)
    _ = tel.DialToAndCall(site, runner)
    _ = tel.DialToAndCallTLS("device.example:992", runner, nil)
}
type localDialer struct{}
func (localDialer) DialToAndCall(string, any) error { return nil }
func scoped(clients <-chan localDialer) {
    select {
    case tel := <-clients:
        _ = tel.DialToAndCall("device.example:23", nil)
    default:
    }
}
"#;
        std::fs::write(workspace.path().join(path), source).unwrap();
        let findings = run_framework_checks(workspace.path(), &[path.into()]);
        let actual: Vec<_> = findings
            .iter()
            .filter_map(|finding| {
                let id = finding.source.rule_id.as_deref()?;
                [LIBXML2_ENTITY_SUBSTITUTION.id, TELNET_CLEARTEXT.id]
                    .contains(&id)
                    .then_some((finding.location.range.start_line, id))
            })
            .collect();
        assert_eq!(
            actual,
            [
                (7, LIBXML2_ENTITY_SUBSTITUTION.id),
                (11, TELNET_CLEARTEXT.id)
            ]
        );
    }

    #[test]
    fn checks_the_stock_ftp_transport_with_a_valid_remote_endpoint() {
        let workspace = tempfile::tempdir().unwrap();
        let path = "transfer.go";
        let source = r#"package transfer
import (
    remote "github.com/jlaffaye/ftp"
    "time"
)
func transfer(site string, options []remote.DialOption) {
    remote.Dial("files.example.invalid:21")
    remote.Dial("files.example.invalid:21", remote.DialWithTimeout(time.Second))
    remote.DialTimeout("files.example.invalid:21", time.Second)
    remote.Connect("[2001:db8::7]:21")
    remote.Dial("ftp://files.example.invalid:21")
    remote.Dial("2001:db8::7:21")
    remote.Dial("127.0.0.1:21")
    remote.Dial("files.example.invalid:21", remote.DialWithExplicitTLS(nil))
    remote.Dial("files.example.invalid:21", options...)
    remote.Dial(site)
}
"#;
        std::fs::write(workspace.path().join(path), source).unwrap();
        let hits = run_framework_checks(workspace.path(), &[path.into()]);
        let lines = hits
            .iter()
            .filter_map(|hit| {
                (hit.source.rule_id.as_deref() == Some(FTP_CLEARTEXT.id))
                    .then_some(hit.location.range.start_line)
            })
            .collect::<Vec<_>>();
        assert_eq!(lines, [7, 8, 9, 10]);
    }
}
