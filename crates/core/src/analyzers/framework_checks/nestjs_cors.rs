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
const CORS: &str = "cors";

pub(super) const RULE: Rule = Rule {
    id: "typescript-nestjs-permissive-cors",
    category: "security",
    subcategories: &["cors"],
    title: "NestJS configuration allows requests from any origin",
    message: "Configure the specific origins that need cross-origin access to this application or endpoint.",
    reference: "https://docs.nestjs.com/security/cors",
};

pub(super) const REGEX_RULE: Rule = Rule {
    id: "typescript-cors-origin-regex-wildcard",
    title: "A CORS origin regex uses a wildcard as a domain separator",
    message: "Escape the domain separator or use exact allowed origin strings.",
    reference: "https://fetch.spec.whatwg.org/#http-cors-protocol",
    ..RULE
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains(CORE)
        && !source.contains(COMMON)
        && !source.contains("'cors'")
        && !source.contains("\"cors\"")
    {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, &[CORE, COMMON, CORS]);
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
            let mut origin = None;
            let permissive = if factory(call) {
                // The two-argument overload takes either options or an adapter.
                if let [_, options] = args.as_slice() {
                    let cors = object_value(*options, "cors", source);
                    origin = cors.and_then(|options| object_value(options, "origin", source));
                    cors.is_some_and(|cors| cors.kind() == "true")
                        || wildcard_origin(origin, source)
                } else {
                    false
                }
            } else if calls.stable_default_call(call, CORS, &writes) {
                if let [options] = args.as_slice() {
                    origin = object_value(*options, "origin", source);
                }
                false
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
                if let [options] = args.as_slice() {
                    origin = object_value(*options, "origin", source);
                }
                args.is_empty() || wildcard_origin(origin, source)
            } else {
                false
            };
            let mut findings = Vec::new();
            if permissive {
                findings.push(RULE.finding(location(path, call, source), Vec::new()));
            }
            if let Some(origin) = origin {
                let candidates = if origin.kind() == "array" {
                    children(origin).collect()
                } else {
                    vec![origin]
                };
                for regex in candidates {
                    if regex.kind() == "regex"
                        && regex
                            .child_by_field_name("flags")
                            .is_none_or(|flags| !text(flags, source).contains(['m', 'v']))
                        && regex.child_by_field_name("pattern").is_some_and(|pattern| {
                            has_wildcard_domain_separator(text(pattern, source))
                        })
                    {
                        findings.push(REGEX_RULE.finding(
                            location(path, regex, source),
                            vec![location(path, call, source)],
                        ));
                    }
                }
            }
            Some(findings)
        })
        .flatten()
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

fn wildcard_origin(origin: Option<Node<'_>>, source: &str) -> bool {
    origin.and_then(|value| string_literal(value, source)) == Some("*")
}

fn has_wildcard_domain_separator(pattern: &str) -> bool {
    let Some(pattern) = pattern.strip_suffix('$') else {
        return false;
    };
    let Some(host) = [
        r"^https:\/\/",
        r"^http:\/\/",
        r"^https?:\/\/",
        r"^(http|https):\/\/",
    ]
    .into_iter()
    .find_map(|prefix| pattern.strip_prefix(prefix)) else {
        return false;
    };
    let mut in_class = false;
    let mut escaped = false;
    let mut previous_label = false;
    let label = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-';
    let bytes = host.as_bytes();
    for (index, &byte) in bytes.iter().enumerate() {
        if escaped {
            if matches!(byte, b'/' | b':') || in_class && !matches!(byte, b'.' | b'd' | b'w' | b'-')
            {
                break;
            }
            escaped = false;
            previous_label = false;
            continue;
        }
        // An unknown class may consume an authority delimiter. Keep scanning
        // past simple label classes only, including ranges within one alphabet.
        if in_class {
            match byte {
                b']' | b'\\' | b'.' => {}
                byte if byte.is_ascii_alphanumeric() => {}
                b'-' if matches!(bytes.get(index + 1), Some(b']')) => {}
                b'-' if index > 0
                    && bytes.get(index + 1).is_some_and(|right| {
                        let left = bytes[index - 1];
                        (left.is_ascii_lowercase() && right.is_ascii_lowercase())
                            || (left.is_ascii_uppercase() && right.is_ascii_uppercase())
                            || (left.is_ascii_digit() && right.is_ascii_digit())
                    }) => {}
                _ => break,
            }
        }
        match byte {
            b'\\' => escaped = true,
            b'[' => in_class = true,
            b']' => in_class = false,
            b':' if !in_class && index >= 2 && &bytes[index - 2..index] == b"(?" => {}
            b'/' | b':' if !in_class => break,
            b'.' if !in_class
                && previous_label
                && bytes.get(index + 1).copied().is_some_and(label) =>
            {
                return true
            }
            _ => {}
        }
        previous_label = !in_class && label(byte);
    }
    false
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
