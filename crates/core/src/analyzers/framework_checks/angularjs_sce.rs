use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::web::{
    node_calls::{string_literal, BindingWrites, NodeCalls},
    BindingScopes,
};
use super::{children, descendants, location, text, Rule};

const ANGULAR: &[&str] = &["angular"];
const SCE: &str = "$sceProvider";
const DELEGATE: &str = "$sceDelegateProvider";

pub(super) const DISABLED: Rule = Rule {
    id: "angularjs-sce-disabled",
    category: "security",
    subcategories: &["xss"],
    title: "AngularJS disables Strict Contextual Escaping",
    message: "Keep Strict Contextual Escaping enabled and pass untrusted data through the appropriate contextual safeguards.",
    reference: "https://docs.angularjs.org/api/ng/provider/$sceProvider",
};

pub(super) const RESOURCE: Rule = Rule {
    id: "angularjs-resource-url-unbounded-trust",
    title: "AngularJS trusts resource URLs with an unrestricted origin pattern",
    message: "Use fixed, trusted origins for template and resource URLs. Apply recursive wildcards only after the origin is fixed.",
    reference: "https://docs.angularjs.org/api/ng/provider/$sceDelegateProvider",
    ..DISABLED
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains(SCE) && !source.contains(DELEGATE) {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, ANGULAR);
    let scopes = BindingScopes::new(root, source);
    let mut findings = Vec::new();
    for config in descendants(root).filter(|node| node.kind() == "call_expression") {
        let Some((module, "config")) = member_call(config, source) else {
            continue;
        };
        let module = calls.stable_initializer(module, &writes).unwrap_or(module);
        let Some((namespace, "module")) = member_call(module, source) else {
            continue;
        };
        let global = namespace.kind() == "identifier"
            && text(namespace, source) == "angular"
            && scopes.visible("angular", namespace).is_none()
            && !super::web::node_calls::inside_named_expression(namespace, "angular", source);
        if !global && calls.stable_api_method(module, ANGULAR, &writes).is_none() {
            continue;
        }
        let Some((callback, injection)) = one_argument(config).and_then(injection_callback) else {
            continue;
        };
        let parameters: Vec<_> = match callback.child_by_field_name("parameters") {
            Some(params) => children(params).filter(|node| !node.is_extra()).collect(),
            None => callback
                .child_by_field_name("parameter")
                .into_iter()
                .collect(),
        };
        if !injection.is_empty() && injection.len() != parameters.len() {
            continue;
        }
        let Some(body) = callback.child_by_field_name("body") else {
            continue;
        };
        for usage in descendants(body).filter(|node| node.kind() == "call_expression") {
            let Some((receiver, method)) = member_call(usage, source) else {
                continue;
            };
            let Some(binding) = calls.unique_binding(receiver) else {
                continue;
            };
            let Some(index) = parameters
                .iter()
                .position(|parameter| *parameter == binding)
            else {
                continue;
            };
            if writes.reassigned(binding) || writes.member_changed(binding, |name| name == method) {
                continue;
            }
            let injected = if let Some(name) = injection.get(index) {
                string_literal(*name, source)
            } else {
                Some(text(binding, source))
            };
            let Some(argument) = one_argument(usage) else {
                continue;
            };
            let rule = match (injected, method, argument.kind()) {
                (Some(SCE), "enabled", "false") => DISABLED,
                (Some(DELEGATE), "resourceUrlWhitelist" | "trustedResourceUrlList", "array")
                    if children(argument).any(|value| {
                        string_literal(value, source).is_some_and(unbounded_origin)
                    }) =>
                {
                    RESOURCE
                }
                _ => continue,
            };
            findings.push(rule.finding(location(path, usage, source), Vec::new()));
        }
    }
    findings
}

fn member_call<'tree, 'source>(
    call: Node<'tree>,
    source: &'source str,
) -> Option<(Node<'tree>, &'source str)> {
    let callee = call.child_by_field_name("function")?;
    if call.kind() != "call_expression" || callee.kind() != "member_expression" {
        return None;
    }
    Some((
        callee.child_by_field_name("object")?,
        text(callee.child_by_field_name("property")?, source),
    ))
}

fn one_argument(node: Node<'_>) -> Option<Node<'_>> {
    let mut args = children(node.child_by_field_name("arguments")?).filter(|node| !node.is_extra());
    let argument = args.next()?;
    args.next().is_none().then_some(argument)
}

fn injection_callback(node: Node<'_>) -> Option<(Node<'_>, Vec<Node<'_>>)> {
    let (function, injection) = if node.kind() == "array" {
        let mut items: Vec<_> = children(node).filter(|node| !node.is_extra()).collect();
        (items.pop()?, items)
    } else {
        (node, Vec::new())
    };
    matches!(function.kind(), "function_expression" | "arrow_function")
        .then_some((function, injection))
}

fn unbounded_origin(pattern: &str) -> bool {
    if pattern.contains("***") {
        return false;
    }
    pattern == "**"
        || pattern.split_once("://").is_some_and(|(scheme, rest)| {
            scheme.contains("**")
                || rest
                    .split(['/', '?', '#'])
                    .next()
                    .is_some_and(|authority| authority.contains("**"))
        })
}
