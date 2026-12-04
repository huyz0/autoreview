use tree_sitter::Node;

use super::{
    apex_string, call_arguments, children, descendants, in_test_scope, local_value, location,
    named, single_argument, text, unparenthesized, writes_local, AgentFinding, Owner,
    PlatformCalls, Rule,
};
use crate::analyzers::framework_checks::web_cleartext::remote_url_host;

pub(in crate::analyzers::framework_checks) const SETTING: &str =
    "artifactChecks.apexNamedCredentials";
pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "apex-authorized-callout-requires-named-credential",
    category: "security",
    subcategories: &["authorization.credentials"],
    title: "Salesforce callout bypasses the required named credential",
    message: "Use the configured Salesforce Named Credential for this service and let it supply authentication.",
    reference: "https://developer.salesforce.com/docs/platform/named-credentials/guide/get-started.html",
};

pub(in crate::analyzers::framework_checks) fn findings(
    path: &str,
    source: &str,
    root: Node<'_>,
    platform: &PlatformCalls,
    hosts: &[&str],
) -> Vec<AgentFinding> {
    descendants(root)
        .filter(|node| node.kind() == "method_invocation" && !in_test_scope(*node, source))
        .filter_map(|send| {
            let (header, endpoint) =
                authorization_on_direct_callout(send, source, platform, hosts)?;
            let mut site = location(path, header, source);
            site.snippet = "Explicit Authorization header [redacted]".into();
            let mut destination = location(path, endpoint, source);
            destination.snippet = "Configured callout destination [redacted]".into();
            let mut callout = location(path, send, source);
            callout.snippet = "Salesforce HTTP callout".into();
            Some(RULE.finding(site, vec![destination, callout]))
        })
        .collect()
}

fn authorization_on_direct_callout<'tree>(
    send: Node<'tree>,
    source: &str,
    platform: &PlatformCalls,
    hosts: &[&str],
) -> Option<(Node<'tree>, Node<'tree>)> {
    if !named(send, "send", source)
        || children(send).any(|part| part.kind() == "safe_navigation_operator")
    {
        return None;
    }
    let sender = local_value(send.child_by_field_name("object")?, source)?;
    if !is_constructor(sender.value, Owner::Http, source, platform) {
        return None;
    }
    let request = single_argument(send)?;
    if request.kind() != "identifier" {
        return None;
    }
    let binding = local_value(request, source)?;
    if !is_constructor(binding.value, Owner::HttpRequest, source, platform) {
        return None;
    }
    let statement = match send.parent()? {
        node if node.kind() == "expression_statement" => node,
        node if node.kind() == "variable_declarator"
            && node.child_by_field_name("value") == Some(send) =>
        {
            node.parent()?
        }
        _ => return None,
    };
    if statement.parent()?.kind() != "block" {
        return None;
    }
    let name = text(request, source);
    let mut header = None;
    let mut endpoint = None;
    for prior in std::iter::successors(statement.prev_named_sibling(), |node| {
        node.prev_named_sibling()
    }) {
        if prior.byte_range().contains(&binding.site.start_byte()) {
            break;
        }
        if matches!(prior.kind(), "return_statement" | "throw_statement") {
            return None;
        }
        let mut references = descendants(prior).filter(|node| {
            node.kind() == "identifier" && text(*node, source).eq_ignore_ascii_case(name)
        });
        let Some(reference) = references.next() else {
            continue;
        };
        if references.next().is_some() || prior.kind() != "expression_statement" {
            return None;
        }
        let operation = children(prior).find(|node| !node.is_extra())?;
        if operation.kind() != "method_invocation"
            || operation.child_by_field_name("object") != Some(reference)
            || children(operation).any(|part| part.kind() == "safe_navigation_operator")
        {
            return None;
        }
        let method = text(operation.child_by_field_name("name")?, source);
        if method.eq_ignore_ascii_case("setEndpoint") {
            if endpoint.is_none() {
                let value = local_value(single_argument(operation)?, source)?;
                let literal = apex_string(value.value, source)?;
                let (scheme, _) = literal.split_once("://")?;
                if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
                    return None;
                }
                let host = remote_url_host(literal, scheme)?;
                if !hosts.iter().any(|allowed| {
                    allowed
                        .trim()
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case(host)
                }) {
                    return None;
                }
                endpoint = Some(operation);
            }
        } else if method.eq_ignore_ascii_case("setHeader") {
            let mut args = call_arguments(operation)?;
            let key = header_name(args.next()?, source)?;
            let value = unparenthesized(args.next()?);
            if args.next().is_some() {
                return None;
            }
            if header.is_none() && key.eq_ignore_ascii_case("Authorization") {
                let value = local_value(value, source).map_or(value, |binding| binding.value);
                if value.kind() == "null_literal"
                    || apex_string(value, source).is_some_and(str::is_empty)
                {
                    return None;
                }
                header = Some(operation);
            }
        } else if ![
            "setBody",
            "setBodyAsBlob",
            "setMethod",
            "setTimeout",
            "setCompressed",
            "setClientCertificateName",
        ]
        .iter()
        .any(|name| method.eq_ignore_ascii_case(name))
        {
            return None;
        }
    }
    Some((header?, endpoint?))
}

fn is_constructor(node: Node<'_>, owner: Owner, source: &str, platform: &PlatformCalls) -> bool {
    node.kind() == "object_creation_expression"
        && node
            .child_by_field_name("type")
            .is_some_and(|kind| platform.type_owner(kind, source) == Some(owner))
        && call_arguments(node).is_some_and(|mut args| args.next().is_none())
}

fn header_name<'source>(node: Node<'_>, source: &'source str) -> Option<&'source str> {
    if let Some(value) = local_value(node, source) {
        return apex_string(value.value, source);
    }
    let node = unparenthesized(node);
    if node.kind() != "identifier" {
        return None;
    }
    let name = text(node, source);
    let mut owners = std::iter::successors(node.parent(), Node::parent);
    let method = owners.find(|owner| {
        matches!(
            owner.kind(),
            "method_declaration" | "constructor_declaration"
        )
    })?;
    if descendants(method).any(|node| {
        writes_local(node, name, source)
            || (matches!(
                node.kind(),
                "formal_parameter" | "catch_formal_parameter" | "enhanced_for_statement"
            ) && named(node, name, source))
    }) {
        return None;
    }
    let class = owners.find(|owner| owner.kind() == "class_declaration")?;
    let fields = children(class.child_by_field_name("body")?)
        .filter(|field| field.kind() == "field_declaration");
    let mut constants = fields.filter_map(|field| {
        let kind = field.child_by_field_name("type")?;
        if !text(kind, source).eq_ignore_ascii_case("String") {
            return None;
        }
        let modifiers = children(field).find(|child| child.kind() == "modifiers")?;
        for flag in ["static", "final"] {
            if !children(modifiers)
                .flat_map(children)
                .any(|modifier| modifier.kind() == flag)
            {
                return None;
            }
        }
        let mut cursor = field.walk();
        let declaration = field
            .children_by_field_name("declarator", &mut cursor)
            .find(|declaration| named(*declaration, name, source))?;
        apex_string(declaration.child_by_field_name("value")?, source)
    });
    let value = constants.next()?;
    constants.next().is_none().then_some(value)
}
