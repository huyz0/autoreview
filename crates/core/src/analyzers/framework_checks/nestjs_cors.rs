use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::web::{
    node_calls::{string_literal, BindingWrites, NodeCalls},
    string_flow::meaningful_children,
};
use super::{children, descendants, location, text, Rule};

const CORE: &str = "@nestjs/core";
const COMMON: &str = "@nestjs/common";

pub(super) const RULE: Rule = Rule {
    id: "typescript-nestjs-permissive-cors",
    category: "security",
    subcategories: &["cors"],
    title: "NestJS configuration allows requests from any origin",
    message: "Configure the specific origins that need cross-origin access to this application or endpoint.",
    reference: "https://docs.nestjs.com/security/cors",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains(CORE) && !source.contains(COMMON) {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, &[CORE, COMMON]);
    let reflected = reflected_app_initializers(root, source, &calls, &writes);
    let factory = |call| {
        calls.stable_api_export_method(call, &[CORE], &writes)
            == Some((CORE, "NestFactory", "create"))
    };
    descendants(root)
        .filter(|node| node.kind() == "call_expression")
        .filter_map(|call| {
            let callee = call.child_by_field_name("function")?;
            let args: Vec<_> =
                meaningful_children(call.child_by_field_name("arguments")?).collect();
            let permissive = if factory(call) {
                // The two-argument overload takes either options or an adapter.
                matches!(args.as_slice(), [_, options]
                if object_value(*options, "cors", source).is_some_and(|cors|
                    cors.kind() == "true" || wildcard_origin(cors, source)))
            } else if call
                .parent()
                .is_some_and(|parent| parent.kind() == "decorator")
                && calls.stable_api_method(call, &[COMMON], &writes) == Some((COMMON, "Header"))
            {
                matches!(args.as_slice(), [name, value]
                if string_literal(*name, source).is_some_and(|name|
                    name.eq_ignore_ascii_case("access-control-allow-origin"))
                && string_literal(*value, source) == Some("*"))
            } else if callee.kind() == "member_expression"
                && callee
                    .child_by_field_name("property")
                    .is_some_and(|name| text(name, source) == "enableCors")
            {
                let receiver = callee.child_by_field_name("object")?;
                let binding = calls.unique_binding(receiver)?;
                if writes.member_changed(binding, |name| name == "enableCors") {
                    return None;
                }
                let initializer = calls.stable_initializer(receiver, &writes)?;
                if reflected.contains(&initializer.id())
                    || initializer.kind() != "await_expression"
                    || !factory(meaningful_children(initializer).next()?)
                {
                    return None;
                }
                args.is_empty()
                    || matches!(args.as_slice(), [options] if wildcard_origin(*options, source))
            } else {
                false
            };
            permissive.then(|| RULE.finding(location(path, call, source), Vec::new()))
        })
        .collect()
}

fn reflected_app_initializers<'t>(
    root: Node<'t>,
    source: &str,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
) -> HashSet<usize> {
    descendants(root)
        .filter(|node| node.kind() == "call_expression")
        .filter_map(|call| {
            let callee = call.child_by_field_name("function")?;
            let owner = callee.child_by_field_name("object")?;
            let method = callee.child_by_field_name("property")?;
            if !matches!(
                (text(owner, source), text(method, source)),
                (
                    "Object",
                    "assign" | "defineProperty" | "defineProperties" | "setPrototypeOf"
                ) | (
                    "Reflect",
                    "set" | "defineProperty" | "deleteProperty" | "setPrototypeOf"
                )
            ) {
                return None;
            }
            let mut target = meaningful_children(call.child_by_field_name("arguments")?).next()?;
            for _ in 0..12 {
                target = calls.stable_initializer(target, writes)?;
                if target.kind() == "await_expression" {
                    return Some(target.id());
                }
            }
            None
        })
        .collect()
}

fn wildcard_origin(node: Node<'_>, source: &str) -> bool {
    object_value(node, "origin", source).and_then(|value| string_literal(value, source))
        == Some("*")
}

pub(super) fn object_value<'t>(node: Node<'t>, wanted: &str, source: &str) -> Option<Node<'t>> {
    if node.kind() != "object" {
        return None;
    }
    for property in children(node).rev().filter(|part| part.kind() != "comment") {
        if property.kind() == "shorthand_property_identifier" {
            if text(property, source) == wanted {
                return Some(property);
            }
            continue;
        }
        if property.kind() != "pair" {
            return None;
        }
        let key = property.child_by_field_name("key")?;
        let key = match key.kind() {
            "property_identifier" => text(key, source),
            "string" => string_literal(key, source)?,
            _ => return None,
        };
        if key == wanted {
            return property.child_by_field_name("value");
        }
    }
    None
}
