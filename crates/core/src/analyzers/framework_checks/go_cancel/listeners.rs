use std::{collections::HashSet, net::Ipv6Addr, path::Path};

use autoreview_langsupport::Language;
use autoreview_schema::{
    artifact_config::ArtifactChecksConfig, AgentFinding, AnalysisCoverageIssue,
};
use globset::GlobSet;
use tree_sitter::Node;

use super::{
    package::{declaration_names, import_alias, local_names},
    package_calls::{non_loopback, selector},
    values::scoped_string,
};
use crate::analyzers::{
    artifact_policy::compile_policy_paths,
    framework_checks::{children, descendants, location, run_sources, text, Rule},
};

pub(in crate::analyzers::framework_checks) const EXPLICIT_BIND: Rule = Rule {
    id: "go-listener-wildcard-bind",
    category: "security",
    subcategories: &["network.service-exposure"],
    title: "Go listener binds to all interfaces in a scoped source file",
    message: "Bind to the specific interface required by this service.",
    reference: "https://pkg.go.dev/net#Listen",
};
pub(in crate::analyzers::framework_checks) const HTTP_TLS: Rule = Rule {
    id: "go-http-listener-requires-tls",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Go HTTP listener serves without required TLS",
    message: "Use an HTTPS listener with the service's certificate and private key.",
    reference: "https://pkg.go.dev/net/http#ListenAndServeTLS",
};
pub(in crate::analyzers::framework_checks) const GRPC_TLS: Rule = Rule {
    id: "go-grpc-listener-requires-tls",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Go gRPC server serves a TCP listener without required TLS",
    message: "Configure server TLS credentials or serve using a TLS listener.",
    reference: "https://pkg.go.dev/google.golang.org/grpc#Creds",
};

pub(in crate::analyzers::framework_checks) const EXPLICIT_BIND_SETTING: &str =
    "artifactChecks.goExplicitListenerBindPaths";
pub(in crate::analyzers::framework_checks) const LISTENER_TLS_SETTING: &str =
    "artifactChecks.goListenerTlsPaths";

pub(in crate::analyzers::framework_checks) fn run(
    project: &Path,
    paths: &[String],
    config: &ArtifactChecksConfig,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let explicit_bind = policy_paths(
        &config.go_explicit_listener_bind_paths,
        EXPLICIT_BIND_SETTING,
        &[&EXPLICIT_BIND],
        coverage,
    );
    let require_tls = policy_paths(
        &config.go_listener_tls_paths,
        LISTENER_TLS_SETTING,
        &[&HTTP_TLS, &GRPC_TLS],
        coverage,
    );
    let selected: Vec<_> = paths
        .iter()
        .filter(|path| explicit_bind.is_match(path) || require_tls.is_match(path))
        .cloned()
        .collect();
    run_sources(
        project,
        &selected,
        |language| language == Language::Go,
        |path, source, root, _| {
            inspect(
                path,
                source,
                root,
                explicit_bind.is_match(path),
                require_tls.is_match(path),
            )
        },
    )
}

fn policy_paths(
    paths: &[String],
    setting: &str,
    rules: &[&Rule],
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> GlobSet {
    compile_policy_paths(paths).unwrap_or_else(|error| {
        for rule in rules {
            coverage.push(AnalysisCoverageIssue {
                analyzer: "autoreview-frameworks".into(),
                reason: "invalid_policy_glob".into(),
                scope: "rule".into(),
                path: Some(".autoreview/config.yaml".into()),
                line: None,
                rule: Some(rule.id.into()),
                detail: format!("Could not apply {setting}: {error}"),
            });
        }
        GlobSet::empty()
    })
}

fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    explicit_bind: bool,
    require_tls: bool,
) -> Vec<AgentFinding> {
    let net = import_alias(root, source, "net", "net");
    let tls = import_alias(root, source, "crypto/tls", "tls");
    let http = import_alias(root, source, "net/http", "http");
    let grpc = import_alias(root, source, "google.golang.org/grpc", "grpc");
    let mut findings = Vec::new();
    for item in children(root).filter(|item| {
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
        let net = net.filter(|alias| !locals.contains(alias));
        let tls = tls.filter(|alias| !locals.contains(alias));
        let http = http.filter(|alias| !locals.contains(alias));
        let grpc = grpc.filter(|alias| !locals.contains(alias));
        for call in descendants(item).filter(|node| node.kind() == "call_expression") {
            let Some((owner, name)) = callee(call, source) else {
                continue;
            };
            let arity = arguments(call).count();
            let rule = match name {
                "ListenAndServe" if require_tls && Some(owner) == http && arity == 2 => &HTTP_TLS,
                "Listen"
                    if explicit_bind
                        && ((Some(owner) == net && arity == 2)
                            || (Some(owner) == tls && arity == 3))
                        && listen_address(call, root, source, &locals)
                            .is_some_and(|address| wildcard(&address)) =>
                {
                    &EXPLICIT_BIND
                }
                _ => continue,
            };
            findings.push(rule.finding(location(path, call, source), vec![]));
        }

        if let (true, Some(grpc), Some(net), Some(body)) =
            (require_tls, grpc, net, item.child_by_field_name("body"))
        {
            findings.extend(grpc_findings(path, source, root, body, &locals, grpc, net));
        }
    }
    findings
}

fn callee<'s>(call: Node<'_>, source: &'s str) -> Option<(&'s str, &'s str)> {
    selector(call.child_by_field_name("function")?, source)
}

fn arguments(call: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    call.child_by_field_name("arguments")
        .into_iter()
        .flat_map(children)
        .filter(|node| !node.is_extra())
}

fn listen_address(
    call: Node<'_>,
    root: Node<'_>,
    source: &str,
    locals: &HashSet<&str>,
) -> Option<String> {
    let mut args = arguments(call);
    let network = scoped_string(root, source, args.next()?, locals)?;
    let address = scoped_string(root, source, args.next()?, locals)?;
    matches!(network.as_str(), "tcp" | "tcp4" | "tcp6").then_some(address)
}

fn wildcard(address: &str) -> bool {
    let Some((host, port)) = address.rsplit_once(':') else {
        return address.is_empty();
    };
    if !port.is_empty()
        && !(port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<u16>().is_ok())
        && !matches!(port, "http" | "https")
    {
        return false;
    }
    matches!(host, "" | "0.0.0.0")
        || host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .and_then(|host| host.parse::<Ipv6Addr>().ok())
            .is_some_and(|ip| {
                ip.is_unspecified() || ip.to_ipv4_mapped().is_some_and(|ip| ip.is_unspecified())
            })
}

fn grpc_findings(
    path: &str,
    source: &str,
    root: Node<'_>,
    body: Node<'_>,
    locals: &HashSet<&str>,
    grpc: &str,
    net: &str,
) -> Vec<AgentFinding> {
    let statements = children(body)
        .find(|node| node.kind() == "statement_list")
        .into_iter()
        .flat_map(children);
    let mut servers = Vec::new();
    let mut listeners = Vec::new();
    for statement in statements.filter(|node| node.kind() == "short_var_declaration") {
        let (Some(left), Some(right)) = (
            statement.child_by_field_name("left"),
            statement.child_by_field_name("right"),
        ) else {
            continue;
        };
        let names: Vec<_> = children(left).filter(|node| !node.is_extra()).collect();
        let mut values = children(right).filter(|node| !node.is_extra());
        let Some(call) = values
            .next()
            .filter(|node| node.kind() == "call_expression")
        else {
            continue;
        };
        if names.is_empty()
            || values.next().is_some()
            || names[0].kind() != "identifier"
            || text(names[0], source) == "_"
        {
            continue;
        }
        match callee(call, source) {
            Some((owner, "NewServer"))
                if owner == grpc
                    && names.len() == 1
                    && arguments(call).all(|option| {
                        callee(option, source).is_some_and(|(receiver, name)| {
                            receiver == grpc
                                && matches!(
                                    name,
                                    "UnaryInterceptor"
                                        | "StreamInterceptor"
                                        | "MaxRecvMsgSize"
                                        | "MaxSendMsgSize"
                                )
                        }) && arguments(option).count() == 1
                    }) =>
            {
                servers.push((names[0], call));
            }
            Some((owner, "Listen"))
                if owner == net
                    && names.len() == 2
                    && arguments(call).count() == 2
                    && listen_address(call, root, source, locals)
                        .is_some_and(|address| wildcard(&address) || non_loopback(&address)) =>
            {
                listeners.push((names[0], call));
            }
            _ => {}
        }
    }

    let mut findings = Vec::new();
    for serve in descendants(body).filter(|node| node.kind() == "call_expression") {
        let Some((server, "Serve")) = callee(serve, source) else {
            continue;
        };
        let mut args = arguments(serve);
        let Some(listener_use) = args.next().filter(|node| node.kind() == "identifier") else {
            continue;
        };
        if args.next().is_some() {
            continue;
        }
        let Some((server_name, constructor)) = servers
            .iter()
            .copied()
            .find(|(name, _)| text(*name, source) == server)
        else {
            continue;
        };
        let Some((listener_name, listen)) = listeners
            .iter()
            .copied()
            .find(|(name, _)| text(*name, source) == text(listener_use, source))
        else {
            continue;
        };
        let server_use = serve
            .child_by_field_name("function")
            .and_then(|node| node.child_by_field_name("operand"));
        if constructor.end_byte().max(listen.end_byte()) >= serve.start_byte() {
            continue;
        }
        // A second reference can alias or replace a receiver, or shadow it
        // along the path to Serve. Only a direct handoff is proven here.
        if descendants(body).any(|node| {
            node.kind() == "identifier"
                && ((text(node, source) == server
                    && node != server_name
                    && Some(node) != server_use)
                    || (text(node, source) == text(listener_use, source)
                        && node != listener_name
                        && node != listener_use))
        }) {
            continue;
        }
        findings.push(GRPC_TLS.finding(
            location(path, constructor, source),
            vec![
                location(path, listen, source),
                location(path, serve, source),
            ],
        ));
    }
    findings
}
