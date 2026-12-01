use tree_sitter::Node;

use super::{string_flow, string_literal, BindingWrites, NodeCalls, Rule};
use crate::analyzers::framework_checks::text;

const CORS: Rule = Rule {
    id: "express-request-to-cors-origin",
    category: "security",
    subcategories: &["web.cors"],
    title: "Express request selects the allowed CORS origin",
    message: "Match the request origin against a server-controlled allowlist before setting Access-Control-Allow-Origin.",
    reference: "https://fetch.spec.whatwg.org/#http-access-control-allow-origin",
};
const FRAME: Rule = Rule {
    id: "express-request-to-frame-options",
    subcategories: &["web.frame-policy"],
    title: "Express request selects the X-Frame-Options policy",
    message: "Set the frame policy from server configuration. Use CSP frame-ancestors for an explicit list of permitted framing origins.",
    reference: "https://www.rfc-editor.org/rfc/rfc7034",
    ..CORS
};
pub(super) const POLICIES: &[(&str, &Rule, &str)] = &[
    ("Access-Control-Allow-Origin", &CORS, "CWE-346"),
    ("X-Frame-Options", &FRAME, "CWE-451"),
];

pub(super) fn policy_name(rule: &Rule) -> Option<&'static str> {
    POLICIES
        .iter()
        .find_map(|(name, policy, _)| (policy.id == rule.id).then_some(*name))
}

pub(super) fn candidates<'t>(
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
    call: Node<'t>,
    method: &str,
    source: &str,
) -> Vec<(Node<'t>, Node<'t>, &'static Rule, &'static str)> {
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let args: Vec<_> = string_flow::meaningful_children(arguments).collect();
    if args.iter().any(|arg| arg.kind() == "spread_element") {
        return Vec::new();
    }
    let object = match (method, args.as_slice()) {
        ("set" | "header" | "setHeader", [name, value]) => {
            let Some(name) = string_literal(*name, source) else {
                return Vec::new();
            };
            return POLICIES
                .iter()
                .filter(|(header, _, _)| header.eq_ignore_ascii_case(name))
                .map(|(_, rule, cwe)| (call, *value, *rule, *cwe))
                .collect();
        }
        ("set" | "header", [headers]) | ("writeHead", [_, headers] | [_, _, headers]) => *headers,
        _ => return Vec::new(),
    };
    let object = if object.kind() == "identifier" {
        let Some(binding) = calls.unique_binding(object) else {
            return Vec::new();
        };
        if writes.member_changed(binding, |_| true) {
            return Vec::new();
        }
        let Some(value) = calls.stable_initializer(object, writes) else {
            return Vec::new();
        };
        value
    } else {
        object
    };
    if object.kind() != "object" {
        return Vec::new();
    }
    let Some(fields) = string_flow::meaningful_children(object)
        .map(|field| {
            if field.kind() == "shorthand_property_identifier" {
                return Some((text(field, source), field, field));
            }
            if field.kind() != "pair" {
                return None;
            }
            let key = field.child_by_field_name("key")?;
            let name = match key.kind() {
                "property_identifier" | "number" => text(key, source),
                "computed_property_name" => {
                    string_literal(string_flow::meaningful_children(key).next()?, source)?
                }
                _ => string_literal(key, source)?,
            };
            Some((name, field, field.child_by_field_name("value")?))
        })
        .collect::<Option<Vec<_>>>()
    else {
        return Vec::new();
    };
    POLICIES
        .iter()
        .filter_map(|(header, rule, cwe)| {
            let mut matches = fields
                .iter()
                .filter(|(name, _, _)| header.eq_ignore_ascii_case(name));
            let (first_name, mut field, mut value) = *matches.next()?;
            for &(name, next_field, next_value) in matches {
                if name != first_name {
                    return None;
                }
                // Repeated exact keys leave only the final property in the object.
                field = next_field;
                value = next_value;
            }
            Some((field, value, *rule, *cwe))
        })
        .collect()
}

pub(super) fn inert_literal_object(object: Node<'_>, source: &str) -> bool {
    string_flow::meaningful_children(object).all(|part| {
        part.kind() == "pair"
            && part
                .child_by_field_name("key")
                .is_some_and(|key| matches!(key.kind(), "property_identifier" | "string"))
            && part.child_by_field_name("value").is_some_and(|value| {
                value.kind() == "number" || string_literal(value, source).is_some()
            })
    })
}

pub(super) fn trusted_guard_value(rule: &Rule, value: &str) -> bool {
    if rule.id == FRAME.id {
        return value.eq_ignore_ascii_case("DENY") || value.eq_ignore_ascii_case("SAMEORIGIN");
    }
    if rule.id == CORS.id {
        return value.split_once("://").is_some_and(|(scheme, authority)| {
            matches!(scheme, "https" | "http")
                && !authority.is_empty()
                && !authority.starts_with(':')
                && !authority.contains(['*', '/', '?', '#', '@'])
                && !authority.chars().any(char::is_whitespace)
        });
    }
    true
}
