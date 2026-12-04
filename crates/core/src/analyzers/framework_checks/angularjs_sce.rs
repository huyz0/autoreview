mod runtime;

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

pub(super) use runtime::RULE as RUNTIME_TRUST;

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
    if !source.contains("$sce") {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, ANGULAR);
    let scopes = BindingScopes::new(root, source);
    let mut findings = Vec::new();
    for registration in descendants(root).filter(|node| node.kind() == "call_expression") {
        let Some((module, registration_method)) = member_call(registration, source) else {
            continue;
        };
        let callback_argument = match registration_method {
            "config" | "run" => one_argument(registration),
            "controller" | "factory" | "service" => named_callback(registration, source),
            _ => None,
        };
        let Some(callback_argument) = callback_argument else {
            continue;
        };
        let Some((callback, injection)) = injection_callback(callback_argument) else {
            continue;
        };
        if calls.unique_binding(module).is_some_and(|binding| {
            writes.member_changed(binding, |member| member == registration_method)
        }) {
            continue;
        }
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
        let parameters: Vec<_> = match callback.child_by_field_name("parameters") {
            Some(params) => children(params).filter(|node| !node.is_extra()).collect(),
            None => callback
                .child_by_field_name("parameter")
                .into_iter()
                .collect(),
        };
        if callback_argument.kind() == "array" && injection.len() != parameters.len() {
            continue;
        }
        let Some(body) = callback.child_by_field_name("body") else {
            continue;
        };
        let injected: Vec<_> = parameters
            .iter()
            .enumerate()
            .filter_map(|(index, binding)| {
                let name = match injection.get(index) {
                    Some(name) => string_literal(*name, source)?,
                    None => text(*binding, source),
                };
                Some((*binding, name))
            })
            .collect();
        if registration_method != "config" {
            if injected.iter().any(|(_, name)| *name == "$sce") {
                findings.extend(runtime::Runtime::inspect(
                    path, source, body, &injected, &calls, &writes,
                ));
            }
            continue;
        }
        for usage in descendants(body).filter(|node| node.kind() == "call_expression") {
            let Some((receiver, method)) = member_call(usage, source) else {
                continue;
            };
            let Some(binding) = calls.unique_binding(receiver) else {
                continue;
            };
            let Some((_, name)) = injected.iter().find(|(parameter, _)| *parameter == binding)
            else {
                continue;
            };
            if writes.member_changed(binding, |member| member == method) {
                continue;
            }
            let Some(argument) = one_argument(usage) else {
                continue;
            };
            let rule = match (*name, method, argument.kind()) {
                (SCE, "enabled", "false") => DISABLED,
                (DELEGATE, "resourceUrlWhitelist" | "trustedResourceUrlList", "array")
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

fn arguments(node: Node<'_>) -> Option<impl Iterator<Item = Node<'_>>> {
    Some(children(node.child_by_field_name("arguments")?).filter(|node| !node.is_extra()))
}

fn one_argument(node: Node<'_>) -> Option<Node<'_>> {
    let mut args = arguments(node)?;
    let argument = args.next()?;
    args.next().is_none().then_some(argument)
}

fn named_callback<'tree>(node: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let mut args = arguments(node)?;
    string_literal(args.next()?, source)?;
    let callback = args.next()?;
    args.next().is_none().then_some(callback)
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
