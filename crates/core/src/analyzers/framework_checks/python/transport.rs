mod peer;
mod requests;
mod tls_version;

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};

use tree_sitter::Node;

use super::arguments::{
    argument_at, call_arguments, integer_literal, plain_string, static_value, Argument,
};
use super::bindings::Target;
use super::{
    calls, children, location, parameter_name, scopes, text, unparenthesized, AgentFinding,
    PythonBindings, Rule, Scope,
};

pub(super) use peer::{LOGGING_LISTENER, SSH_HOST_KEY};
pub(super) use requests::{REQUEST_TIMEOUT, RESPONSE_JSON, RESPONSE_STATUS};
pub(super) use tls_version::OLD_TLS;

pub(super) const TLS_VERIFICATION: Rule = Rule {
    id: "python-tls-verification-disabled",
    category: "security",
    subcategories: &["network.tls"],
    title: "Python TLS peer verification is disabled",
    message: "Verify the peer certificate and hostname. Configure a trusted CA bundle when the service uses a private CA.",
    reference: "https://docs.python.org/3/library/ssl.html#ssl.SSLContext.verify_mode",
};

pub(super) const CLEARTEXT_URL: Rule = Rule {
    id: "python-cleartext-client-url",
    subcategories: &["network.transport"],
    title: "Python client selects a cleartext transport",
    message: "Use HTTPS for remote web requests, SSH for remote terminals, and an encrypted protocol for file transfers.",
    reference: "https://cwe.mitre.org/data/definitions/319.html",
    ..TLS_VERIFICATION
};

pub(super) const PLAIN_FTP: Rule = Rule {
    id: "python-plaintext-ftp-client",
    title: "Python constructs a plaintext FTP client",
    message: "Use a protected file transfer protocol. If you use FTP_TLS, protect both the control and data channels.",
    reference: "https://docs.python.org/3/library/ftplib.html#ftplib.FTP_TLS",
    ..CLEARTEXT_URL
};

enum Address {
    RequestsUrl,
    UrllibUrl,
    PoolHost,
    TelnetHost,
}

pub(super) fn inspect_call<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(callee) = call.child_by_field_name("function").map(unparenthesized) else {
        return;
    };
    let permit = |write| member(file, write) == Some("_create_default_https_context");
    if let Some(target) = imported(file, callee, permit) {
        let name = target.name.as_str();
        findings.extend(tls_version::fixed_protocol(file, call, name, target.import));
        if name == "ftplib.FTP" {
            findings.push(report(
                file,
                &PLAIN_FTP,
                call,
                target.import,
                "Plain FTP client",
                "CWE-319",
            ));
        } else if name == "telnetlib.Telnet" {
            inspect_telnet(file, call, target.import, findings);
        } else if name == "ssl._create_unverified_context" {
            if server_auth(file, call, usize::MAX) && disables_hostname(file, call) {
                findings.push(report(
                    file,
                    &TLS_VERIFICATION,
                    call,
                    target.import,
                    "Unverified TLS client context",
                    "CWE-295",
                ));
            }
        } else if urllib3_pool(name) {
            if let Some(Argument::Value(option)) =
                argument_at(call, usize::MAX, "cert_reqs", file.source)
            {
                let (value, aliases) = static_value(&file.bindings, option);
                if disables_certificates(file, value) {
                    findings.push(report(
                        file,
                        &TLS_VERIFICATION,
                        call,
                        std::iter::once(option).chain(aliases).chain(target.import),
                        "Certificate verification disabled",
                        "CWE-295",
                    ));
                }
            }
        } else if matches!(
            name,
            "urllib3.HTTPConnectionPool" | "urllib3.connectionpool.HTTPConnectionPool"
        ) {
            inspect_url(
                file,
                call,
                (0, "host"),
                Address::PoolHost,
                target.import,
                findings,
            );
        } else if name == "json.loads" {
            findings.extend(requests::response_json(file, call, target.import));
        } else if let Some(method) = requests_method(name) {
            if let Some(position) = request_url_slot(method) {
                inspect_url(
                    file,
                    call,
                    position,
                    Address::RequestsUrl,
                    target.import,
                    findings,
                );
                inspect_verify(file, call, target.import, findings);
                findings.extend(requests::timeout(file, call, usize::MAX, target.import));
                if method != "head" {
                    findings.extend(requests::unchecked_status(file, call, target.import));
                }
            } else if method == "Request" {
                inspect_url(
                    file,
                    call,
                    (1, "url"),
                    Address::RequestsUrl,
                    target.import,
                    findings,
                );
            }
        } else if name == "urllib.request.Request"
            || name == "urllib.request.urlopen"
            || name == "urllib.request.urlretrieve"
        {
            inspect_url(
                file,
                call,
                (0, "url"),
                Address::UrllibUrl,
                target.import,
                findings,
            );
        }
        return;
    }
    let Some((method, receiver)) = member(file, callee).zip(callee.child_by_field_name("object"))
    else {
        return;
    };
    if request_url_slot(method).is_none()
        && !matches!(
            method,
            "send" | "open" | "start" | "set_missing_host_key_policy" | "set_min_proto_version"
        )
    {
        return;
    }
    let Some((factory, setup, evidence)) = factory_origin(file, receiver) else {
        return;
    };
    if session_factory(&factory.name) {
        if let Some(position) = request_url_slot(method) {
            inspect_url(
                file,
                call,
                position,
                Address::RequestsUrl,
                evidence.iter().copied(),
                findings,
            );
            let timeout_slot = if method == "request" { 8 } else { usize::MAX };
            findings.extend(requests::timeout(
                file,
                call,
                timeout_slot,
                evidence.iter().copied(),
            ));
        }
        if method == "send" || request_url_slot(method).is_some() {
            inspect_verify(file, call, evidence, findings);
        }
    } else if method == "open" && factory.name == "telnetlib.Telnet" {
        inspect_telnet(file, call, evidence, findings);
    } else if method == "open"
        && matches!(
            factory.name.as_str(),
            "urllib.request.OpenerDirector" | "urllib.request.build_opener"
        )
    {
        inspect_url(
            file,
            call,
            (0, "fullurl"),
            Address::UrllibUrl,
            evidence,
            findings,
        );
    } else {
        findings.extend(match method {
            "set_missing_host_key_policy" => {
                peer::missing_host_key_policy(file, call, &factory.name, evidence)
            }
            "start" => peer::logging_listener(file, call, &factory.name, setup, evidence),
            "set_min_proto_version" => {
                tls_version::openssl_minimum(file, call, &factory.name, evidence)
            }
            _ => None,
        });
    }
}

pub(super) fn inspect_assignment<'tree>(
    file: &PythonBindings<'_, 'tree>,
    assignment: Node<'tree>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some((left, right)) = assignment
        .child_by_field_name("left")
        .zip(assignment.child_by_field_name("right"))
    else {
        return;
    };
    let Some(setting) = member(file, left) else {
        return;
    };
    if setting == "_create_default_https_context" {
        let permit = |write| member(file, write) == Some("_create_default_https_context");
        let Some(default) = imported(file, left, permit) else {
            return;
        };
        let Some(replacement) = imported(file, right, permit) else {
            return;
        };
        if default.name == "ssl._create_default_https_context"
            && replacement.name == "ssl._create_unverified_context"
        {
            findings.push(report(
                file,
                &TLS_VERIFICATION,
                assignment,
                default.import.into_iter().chain(replacement.import),
                "Default HTTPS factory replaced with unverified TLS context",
                "CWE-295",
            ));
        }
        return;
    }
    if !matches!(setting, "verify" | "check_hostname" | "minimum_version") {
        return;
    }
    let Some(receiver) = left.child_by_field_name("object") else {
        return;
    };
    let Some((factory, call, evidence)) = factory_origin(file, receiver) else {
        return;
    };
    if setting == "minimum_version" {
        findings.extend(tls_version::minimum_version(
            file,
            assignment,
            right,
            &factory.name,
            evidence,
        ));
        return;
    }
    let (value, aliases) = static_value(&file.bindings, right);
    if value.kind() != "false" {
        return;
    }
    let session_default = setting == "verify" && session_factory(&factory.name);
    let tls_client = setting == "check_hostname" && client_context(file, &factory.name, call);
    if session_default || tls_client {
        let description = if session_default {
            "Requests session certificate verification disabled"
        } else {
            "TLS client hostname verification disabled"
        };
        findings.push(report(
            file,
            &TLS_VERIFICATION,
            assignment,
            evidence.into_iter().chain(aliases),
            description,
            "CWE-295",
        ));
    }
}

fn inspect_verify<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    related: impl IntoIterator<Item = Node<'tree>>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(Argument::Value(option)) = argument_at(call, usize::MAX, "verify", file.source) else {
        return;
    };
    let (value, aliases) = static_value(&file.bindings, option);
    if value.kind() == "false" {
        findings.push(report(
            file,
            &TLS_VERIFICATION,
            call,
            std::iter::once(option).chain(aliases).chain(related),
            "Requests certificate verification disabled",
            "CWE-295",
        ));
    }
}

fn inspect_telnet<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    related: impl IntoIterator<Item = Node<'tree>>,
    findings: &mut Vec<AgentFinding>,
) {
    const PARAMETERS: [&str; 3] = ["host", "port", "timeout"];
    let Some((positionals, keywords)) = call_arguments(file.source, call) else {
        return;
    };
    if positionals.len() > PARAMETERS.len()
        || keywords
            .keys()
            .any(|name| !PARAMETERS[positionals.len()..].contains(name))
    {
        return;
    }
    inspect_url(
        file,
        call,
        (0, "host"),
        Address::TelnetHost,
        related,
        findings,
    );
}

fn inspect_url<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    (slot, keyword): (usize, &str),
    address: Address,
    related: impl IntoIterator<Item = Node<'tree>>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(Argument::Value(url)) = argument_at(call, slot, keyword, file.source) else {
        return;
    };
    let (mut value, mut aliases) = static_value(&file.bindings, url);
    if let Some((default, parameter)) = parameter_default(file, value) {
        value = default;
        aliases.push(parameter);
    }
    let Some(endpoint) = plain_string(value, file.source) else {
        return;
    };
    let description = match address {
        Address::PoolHost
            if !endpoint.contains(['/', '@', '?', '#']) && remote_authority(endpoint).is_some() =>
        {
            "Remote plaintext HTTP connection pool [redacted]"
        }
        Address::TelnetHost
            if (endpoint.parse::<IpAddr>().is_ok()
                || !endpoint.contains([':', '/', '@', '?', '#', '[', ']']))
                && remote_host(endpoint).is_some() =>
        {
            "Remote plaintext Telnet connection [redacted]"
        }
        Address::RequestsUrl | Address::UrllibUrl => match cleartext_remote_scheme(endpoint) {
            Some("http") => "Remote HTTP URL [redacted]",
            Some("ftp") if matches!(address, Address::UrllibUrl) => "Remote FTP URL [redacted]",
            _ => return,
        },
        _ => return,
    };
    let auth = if matches!(address, Address::RequestsUrl)
        && cleartext_remote_scheme(endpoint) == Some("http")
    {
        requests::basic_auth(file, call)
    } else {
        None
    };
    let (description, cwe) = if auth.is_some() {
        (
            "Remote HTTP request supplies authentication [redacted]",
            "CWE-523",
        )
    } else {
        (description, "CWE-319")
    };
    findings.push(report(
        file,
        &CLEARTEXT_URL,
        call,
        std::iter::once(url)
            .chain(aliases)
            .chain(auth)
            .chain(related),
        description,
        cwe,
    ));
}

pub(super) fn requests_method(name: &str) -> Option<&str> {
    name.strip_prefix("requests.api.")
        .or_else(|| name.strip_prefix("requests."))
}

pub(super) fn request_url_slot(method: &str) -> Option<(usize, &'static str)> {
    match method {
        "request" => Some((1, "url")),
        "get" | "head" | "post" | "put" | "patch" | "delete" | "options" => Some((0, "url")),
        _ => None,
    }
}

pub(super) fn session_factory(name: &str) -> bool {
    matches!(
        name,
        "requests.Session"
            | "requests.sessions.Session"
            | "requests.session"
            | "requests.sessions.session"
    )
}

fn urllib3_pool(name: &str) -> bool {
    matches!(
        name,
        "urllib3.PoolManager"
            | "urllib3.ProxyManager"
            | "urllib3.poolmanager.PoolManager"
            | "urllib3.poolmanager.ProxyManager"
            | "urllib3.connection_from_url"
            | "urllib3.connectionpool.connection_from_url"
            | "urllib3.proxy_from_url"
            | "urllib3.poolmanager.proxy_from_url"
            | "urllib3.HTTPSConnectionPool"
            | "urllib3.connectionpool.HTTPSConnectionPool"
    )
}

fn client_context<'tree>(
    file: &PythonBindings<'_, 'tree>,
    factory: &str,
    call: Node<'tree>,
) -> bool {
    match factory {
        "ssl.create_default_context" => server_auth(file, call, 0),
        "ssl.SSLContext" => matches!(
            argument_at(call, 0, "protocol", file.source),
            Some(Argument::Value(protocol)) if is_ssl_value(file, protocol, "ssl.PROTOCOL_TLS_CLIENT")
        ),
        _ => false,
    }
}

fn server_auth<'tree>(file: &PythonBindings<'_, 'tree>, call: Node<'tree>, slot: usize) -> bool {
    match argument_at(call, slot, "purpose", file.source) {
        Some(Argument::Omitted) => true,
        Some(Argument::Value(purpose)) => is_ssl_value(file, purpose, "ssl.Purpose.SERVER_AUTH"),
        None => false,
    }
}

fn disables_hostname<'tree>(file: &PythonBindings<'_, 'tree>, call: Node<'tree>) -> bool {
    match argument_at(call, usize::MAX, "check_hostname", file.source) {
        Some(Argument::Omitted) => true,
        Some(Argument::Value(value)) => static_value(&file.bindings, value).0.kind() == "false",
        None => false,
    }
}

fn disables_certificates<'tree>(file: &PythonBindings<'_, 'tree>, value: Node<'tree>) -> bool {
    matches!(plain_string(value, file.source), Some("NONE" | "CERT_NONE"))
        || integer_literal(value, file.source) == Some(0)
        || is_ssl_value(file, value, "ssl.CERT_NONE")
}

fn is_ssl_value<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
    expected: &str,
) -> bool {
    imported(file, value, |write| {
        member(file, write) == Some("_create_default_https_context")
    })
    .is_some_and(|target| target.name == expected)
}

fn factory_origin<'tree>(
    file: &PythonBindings<'_, 'tree>,
    receiver: Node<'tree>,
) -> Option<(Target<'tree>, Node<'tree>, Vec<Node<'tree>>)> {
    let mut value = unparenthesized(receiver);
    let mut evidence = Vec::new();
    while let Some((next, declaration)) = file.bindings.value_with_member_writes(value, |write| {
        matches!(
            member(file, write),
            Some("verify" | "check_hostname" | "minimum_version" | "maximum_version")
        )
    }) {
        evidence.push(declaration);
        value = next;
    }
    let (value, aliases) = static_value(&file.bindings, value);
    evidence.extend(aliases);
    if value.kind() != "call" {
        return None;
    }
    let target = imported(file, value.child_by_field_name("function")?, |write| {
        member(file, write) == Some("_create_default_https_context")
    })?;
    evidence.push(value);
    evidence.extend(target.import);
    Some((target, value, evidence))
}

fn imported<'tree>(
    file: &PythonBindings<'_, 'tree>,
    callee: Node<'tree>,
    permits: impl Fn(Node<'tree>) -> bool + Copy,
) -> Option<Target<'tree>> {
    let target = file
        .bindings
        .resolve_aliases_with_member_writes(callee, permits)?;
    (target.import.is_some() && !calls::local_module(file.project, file.path, &target.name))
        .then_some(target)
}

fn parameter_default<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    if value.kind() != "identifier" || !file.bindings.is_unchanged_parameter(value) {
        return None;
    }
    let (_, Scope::Function(function)) = scopes(value).next()? else {
        return None;
    };
    let parameter = children(function.child_by_field_name("parameters")?).find(|node| {
        parameter_name(*node)
            .is_some_and(|name| text(name, file.source) == text(value, file.source))
    })?;
    Some((
        unparenthesized(parameter.child_by_field_name("value")?),
        parameter,
    ))
}

fn cleartext_remote_scheme(url: &str) -> Option<&'static str> {
    let (scheme, tail) = url.trim().split_once("://")?;
    let scheme = if scheme.eq_ignore_ascii_case("http") {
        "http"
    } else if scheme.eq_ignore_ascii_case("ftp") {
        "ftp"
    } else {
        return None;
    };
    let authority = tail.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    remote_authority(authority)?;
    Some(scheme)
}

fn remote_authority(authority: &str) -> Option<()> {
    let host = if let Some(ip) = authority.strip_prefix('[') {
        let (ip, port) = ip.split_once(']')?;
        if !port.is_empty() && !port.starts_with(':') {
            return None;
        }
        ip.parse::<Ipv6Addr>().ok()?;
        ip
    } else {
        authority.split(':').next()?
    };
    remote_host(host)
}

fn remote_host(host: &str) -> Option<()> {
    let host = host.trim_end_matches('.');
    if host.is_empty()
        || host
            .chars()
            .any(|value| value.is_whitespace() || value.is_control())
    {
        return None;
    }
    let lower = host.to_ascii_lowercase();
    let loopback = lower == "localhost"
        || lower.ends_with(".localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| match ip {
            IpAddr::V6(ip) => {
                ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
            IpAddr::V4(ip) => ip.is_loopback(),
        });
    (!loopback).then_some(())
}

fn member<'file>(file: &PythonBindings<'file, '_>, node: Node<'_>) -> Option<&'file str> {
    node.child_by_field_name("attribute")
        .map(|part| text(part, file.source))
}

fn report<'tree>(
    file: &PythonBindings<'_, 'tree>,
    rule: &Rule,
    node: Node<'tree>,
    related: impl IntoIterator<Item = Node<'tree>>,
    description: &str,
    cwe: &str,
) -> AgentFinding {
    let mut anchor = location(file.path, node, file.source);
    anchor.snippet = description.into();
    let mut seen = BTreeSet::from([(anchor.range.start_line, anchor.range.end_line)]);
    let locations = related
        .into_iter()
        .map(|node| {
            let mut evidence = location(file.path, node, file.source);
            evidence.snippet = "Evidence for this transport setting [redacted]".into();
            evidence
        })
        .filter(|evidence| seen.insert((evidence.range.start_line, evidence.range.end_line)))
        .collect();
    let mut finding = rule.finding(anchor, locations);
    if let Some(meta) = &mut finding.meta {
        meta.insert("cwe".into(), serde_json::json!([cwe]));
    }
    finding
}
