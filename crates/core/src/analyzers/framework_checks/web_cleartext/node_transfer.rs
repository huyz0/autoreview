use std::collections::HashSet;

use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::node_http::{optional_call, positive_port, reflective_export_write, remote_option_host};
use super::{string_literal, unparenthesized, BindingWrites, NodeCalls};
use crate::analyzers::framework_checks::{children, descendants, location, text, Rule};

pub(in crate::analyzers::framework_checks) const FTP_RULE: Rule = Rule {
    id: "node-ftp-cleartext-connection",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Node FTP opens a remote cleartext control connection",
    message: "Use SFTP or an FTPS client that verifies the server identity for remote transfers.",
    reference: "https://github.com/mscdex/node-ftp#methods",
};

pub(in crate::analyzers::framework_checks) const TELNET_RULE: Rule = Rule {
    id: "node-telnet-client-cleartext-connection",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Node Telnet opens a remote cleartext connection",
    message: "Use SSH with server identity verification for remote connections.",
    reference: "https://github.com/mkozjak/node-telnet-client",
};

const FTP: &[&str] = &["ftp"];
const TELNET: &[&str] = &["telnet-client"];
const MODULES: &[&str] = &["ftp", "telnet-client"];

pub(in crate::analyzers::framework_checks) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if root.has_error()
        || !source.contains("connect")
        || !MODULES.iter().any(|m| source.contains(m))
    {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, MODULES);
    let ftp = transport_unmodified(root, &calls, &writes, source, FTP, "default");
    let telnet = transport_unmodified(root, &calls, &writes, source, TELNET, "Telnet");
    descendants(root)
        .filter(|call| call.kind() == "call_expression")
        .filter_map(|call| {
            if optional_call(call) {
                return None;
            }
            let (receiver, "connect") = calls.member(call.child_by_field_name("function")?)? else {
                return None;
            };
            if receiver.kind() != "identifier" {
                return None;
            }
            let mut args =
                children(call.child_by_field_name("arguments")?).filter(|node| !node.is_extra());
            let options = calls.options_object(args.next()?, call)?;
            if args.next().is_some() {
                return None;
            }
            let binding = calls.unique_reference_binding(receiver)?;
            if writes.member_changed(binding, |name| name == "connect") {
                return None;
            }
            let parent = call.parent()?;
            let statement = if parent.kind() == "await_expression" {
                parent.parent()?
            } else {
                parent
            };
            if statement.kind() != "expression_statement" {
                return None;
            }
            let constructor =
                adjacent_constructor(statement, receiver, Some(options), &calls, &writes)?;
            let (rule, is_ftp) = match calls.stable_api_method(constructor, MODULES, &writes)? {
                ("ftp", "default") if ftp => (&FTP_RULE, true),
                ("telnet-client", "Telnet") if telnet => (&TELNET_RULE, false),
                _ => return None,
            };
            if !remote_destination(options, source, is_ftp) {
                return None;
            }
            let mut anchor = location(path, call, source);
            anchor.snippet = "Client connects to a remote cleartext endpoint".into();
            let mut client = location(path, constructor, source);
            client.snippet = "Same client is constructed here".into();
            let mut endpoint = location(path, options, source);
            endpoint.snippet = "Connection settings for the remote endpoint".into();
            let mut finding = rule.finding(anchor, vec![client, endpoint]);
            finding.severity = Severity::Low;
            Some(finding)
        })
        .collect()
}

pub(super) fn transport_unmodified<'tree>(
    root: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    source: &str,
    modules: &[&str],
    export: &str,
) -> bool {
    !writes.namespace_member_changed(modules, |name| {
        matches!(name, "prototype" | "connect") || name == export
    }) && !writes.export_member_changed(modules, export, |name| {
        matches!(name, "prototype" | "connect")
    }) && !descendants(root)
        .any(|call| reflective_export_write(call, calls, writes, source, modules))
}

pub(super) fn adjacent_constructor<'tree>(
    statement: Node<'tree>,
    receiver: Node<'tree>,
    options: Option<Node<'tree>>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    let binding = calls.unique_reference_binding(receiver)?;
    let constructor = unparenthesized(calls.stable_initializer(receiver, writes)?)?;
    if constructor.kind() != "new_expression"
        || children(constructor.child_by_field_name("arguments")?).any(|arg| !arg.is_extra())
    {
        return None;
    }
    let declaration = binding.parent()?.parent()?;
    if children(declaration)
        .filter(|node| node.kind() == "variable_declarator")
        .count()
        != 1
    {
        return None;
    }
    let previous = std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling)
        .find(|node| !node.is_extra())?;
    if declaration == previous {
        return Some(constructor);
    }
    let options_binding = options?.parent()?;
    if options_binding.kind() != "variable_declarator"
        || options_binding.parent()? != previous
        || children(previous)
            .filter(|node| node.kind() == "variable_declarator")
            .count()
            != 1
    {
        return None;
    }
    let before_options =
        std::iter::successors(previous.prev_named_sibling(), Node::prev_named_sibling)
            .find(|node| !node.is_extra())?;
    (declaration == before_options).then_some(constructor)
}

fn remote_destination(options: Node<'_>, source: &str, is_ftp: bool) -> bool {
    let mut seen = HashSet::new();
    let mut host = None;
    let mut port = None;
    for pair in children(options).filter(|node| !node.is_extra()) {
        if pair.kind() != "pair" {
            return false;
        }
        let (Some(key), Some(value)) = (
            pair.child_by_field_name("key"),
            pair.child_by_field_name("value"),
        ) else {
            return false;
        };
        let name = if key.kind() == "property_identifier" {
            text(key, source)
        } else {
            let Some(name) = string_literal(key, source) else {
                return false;
            };
            name
        };
        if !seen.insert(name) {
            return false;
        }
        match name {
            "host" => host = string_literal(value, source),
            "port" if value.kind() == "number" && positive_port(text(value, source)) => {
                port = Some(text(value, source));
            }
            "secure" if is_ftp && value.kind() == "false" => {}
            "user" | "password" if is_ftp && string_literal(value, source).is_some() => {}
            "negotiationMandatory" if !is_ftp && matches!(value.kind(), "true" | "false") => {}
            _ => return false,
        }
    }
    host.is_some_and(|host| remote_option_host(host, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn requires_a_standard_remote_client_and_the_same_immediately_connected_receiver() {
        let source = r#"const FTP = require('ftp');
const {Telnet} = require('telnet-client');
const ftp = new FTP();
ftp.connect({host: 'example.invalid', secure: false});
const tls = new FTP();
tls.connect({host: 'example.invalid', secure: 'implicit'});
async function check() {
    const client = new Telnet();
    const params = {host: 'example.invalid', port: 2023};
    await client.connect(params);
    const local = new Telnet();
    await local.connect({host: 'localhost'});
    const tunneled = new Telnet();
    await tunneled.connect({host: 'example.invalid', sock: tunnel});
}
"#;
        let tree = parser_for(Language::JavaScript)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let hits = inspect("transport.js", source, tree.root_node());
        assert_eq!(
            hits.iter()
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            [4, 10],
        );
    }
}
