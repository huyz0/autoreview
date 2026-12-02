use std::net::IpAddr;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{children, descendants, location, text, Rule};
use super::package::{local_names, package_alias, File};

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

pub(super) fn findings(file: &File) -> Vec<AgentFinding> {
    let source = &file.source;
    let ssh = package_alias(file, "golang.org/x/crypto/ssh", "ssh");
    let os = package_alias(file, "os", "os");
    let ioutil = package_alias(file, "io/ioutil", "ioutil");
    let pprof = descendants(file.root())
        .filter(|node| node.kind() == "import_spec")
        .filter_map(|node| node.child_by_field_name("path"))
        .find(|path| text(*path, source).trim_matches(['"', '`']) == "net/http/pprof");
    let http = pprof.and_then(|_| package_alias(file, "net/http", "http"));
    if [ssh, http, os, ioutil]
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
        let locals = local_names(item, source);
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
