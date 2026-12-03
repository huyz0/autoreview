use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    browser_automation, delivery, enclosing_function, node_vm, parameter, redirects, string_flow,
    text, BindingWrites, Review, Rule, SQL,
};
use crate::analyzers::framework_checks::{
    descendants,
    web::{
        ambient::Ambient,
        evaluation::{Environment, Evaluation},
        node_calls::literal_property,
        node_vm::MODULES,
        pattern_bindings,
    },
};

pub(super) const VM_RULE: Rule = Rule {
    id: "javascript-lambda-event-to-node-vm-code",
    subcategories: &["injection.code"],
    title: "A Lambda-style handler passes event data as Node VM code",
    message: "Keep the VM program fixed and pass Lambda event values separately as data.",
    reference: "https://docs.aws.amazon.com/lambda/latest/dg/nodejs-handler.html",
    ..SQL
};

pub(super) const EVAL_RULE: Rule = Rule {
    id: "javascript-lambda-event-to-dynamic-code",
    title: "A Lambda-style handler uses event data as JavaScript source",
    message: "Select fixed behavior and pass event values as data.",
    ..VM_RULE
};

pub(super) fn inspect<'tree>(
    review: &Review<'tree, '_>,
    root: Node<'tree>,
    vm: bool,
    dynamic: bool,
    automation: bool,
) -> Vec<AgentFinding> {
    let mut modules = Vec::new();
    if vm {
        modules.extend_from_slice(MODULES);
    }
    if automation {
        modules.extend_from_slice(browser_automation::MODULES);
    }
    let writes = BindingWrites::new(root, &review.calls, &modules);
    let common = common_js_handler(review, root, &writes);
    let module = module_handler(review, root, &writes);
    let Some((handler, registration)) = common.or(module) else {
        return Vec::new();
    };
    let Some((input, body)) = parameter(handler, 0).zip(handler.child_by_field_name("body")) else {
        return Vec::new();
    };
    let bindings: Vec<_> = pattern_bindings(input)
        .into_iter()
        .filter(|binding| {
            review.calls.unique_binding(*binding) == Some(*binding)
                && !writes.member_changed(*binding, |_| true)
        })
        .collect();
    if bindings.is_empty() {
        return Vec::new();
    }
    let ambient = dynamic.then(|| {
        Ambient::new(
            root,
            &review.calls,
            review.source,
            &writes,
            Environment::Node,
        )
    });
    let evaluation = ambient.as_ref().map(|ambient| Evaluation {
        calls: &review.calls,
        ambient,
        writes: &writes,
        environment: Environment::Node,
    });
    let event_source = |part| event_origin(review, part, input, &bindings, &writes);
    let origin_of = |program| delivery::code_origin(review, program, &writes, &event_source);
    let cdp = automation && review.source.contains("chrome-remote-interface");
    descendants(body)
        .filter(|site| {
            matches!(site.kind(), "call_expression" | "new_expression")
                && enclosing_function(*site).is_some_and(|scope| {
                    scope == handler
                        || cdp
                            && browser_automation::cdp::in_callback(review, scope, handler, &writes)
                })
        })
        .filter_map(|site| {
            if automation {
                if let Some(finding) = browser_automation::finding(
                    review,
                    site,
                    &[registration],
                    &writes,
                    event_source,
                ) {
                    return Some(finding);
                }
            }
            if enclosing_function(site) != Some(handler) {
                return None;
            }
            if vm {
                if let Some((program, binding)) = node_vm::program(review, site, &writes) {
                    let origin = origin_of(program)?;
                    return Some(
                        review.finding(
                            site,
                            &VM_RULE,
                            "CWE-94",
                            std::iter::once(origin)
                                .chain((program != origin).then_some(program))
                                .chain([registration])
                                .chain(binding),
                        ),
                    );
                }
            }
            let (argument, origin) = evaluation
                .as_ref()?
                .code_arguments(site)?
                .into_iter()
                .map(redirects::unparenthesized)
                .filter(|argument| {
                    delivery::unlisted_value_reaches(review, site, *argument, &writes)
                })
                .find_map(|argument| Some((argument, origin_of(argument)?)))?;
            Some(
                review.finding(
                    site,
                    &EVAL_RULE,
                    "CWE-95",
                    std::iter::once(origin)
                        .chain((argument != origin).then_some(argument))
                        .chain([registration]),
                ),
            )
        })
        .collect()
}

fn module_handler<'tree>(
    review: &Review<'tree, '_>,
    root: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let mut handlers = string_flow::meaningful_children(root)
        .filter(|node| {
            node.kind() == "export_statement" && node.child_by_field_name("source").is_none()
        })
        .filter_map(|export| {
            let type_only = export
                .children(&mut export.walk())
                .any(|token| matches!(token.kind(), "type" | "default"));
            if type_only {
                return None;
            }
            if let Some(declaration) = export.child_by_field_name("declaration") {
                if declaration.kind() == "function_declaration" {
                    let name = declaration.child_by_field_name("name")?;
                    return exported_handler_name(review, name, writes)
                        .then_some((declaration, name));
                }
                if matches!(
                    declaration.kind(),
                    "lexical_declaration" | "variable_declaration"
                ) {
                    return string_flow::meaningful_children(declaration).find_map(|decl| {
                        let name = decl.child_by_field_name("name")?;
                        if !exported_handler_name(review, name, writes) {
                            return None;
                        }
                        let value = decl.child_by_field_name("value")?;
                        Some((review.calls.stable_function(value, writes)?, name))
                    });
                }
            }
            let clause = string_flow::meaningful_children(export)
                .find(|node| node.kind() == "export_clause")?;
            string_flow::meaningful_children(clause)
                .filter(|part| {
                    part.kind() == "export_specifier"
                        && !part
                            .children(&mut part.walk())
                            .any(|token| token.kind() == "type")
                })
                .find_map(|part| {
                    let local = part.child_by_field_name("name")?;
                    let exported = part.child_by_field_name("alias").unwrap_or(local);
                    (text(exported, review.source) == "handler").then_some(())?;
                    Some((review.calls.stable_function(local, writes)?, exported))
                })
        });
    let handler = handlers.next()?;
    handlers.next().is_none().then_some(handler)
}

fn exported_handler_name(
    review: &Review<'_, '_>,
    name: Node<'_>,
    writes: &BindingWrites<'_>,
) -> bool {
    text(name, review.source) == "handler" && !writes.reassigned(name)
}

fn common_js_handler<'tree>(
    review: &Review<'tree, '_>,
    root: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let mut handler = None;
    let mut exports_linked = true;
    for statement in string_flow::meaningful_children(root) {
        let direct = (statement.kind() == "expression_statement")
            .then(|| string_flow::meaningful_children(statement).next())
            .flatten()
            .and_then(export_write);
        if let Some((target, value)) = direct {
            let target = redirects::unparenthesized(target);
            if common_js_name(review, target, "exports") {
                exports_linked = value.is_some_and(|node| is_module_exports(review, node));
                continue;
            }
            if is_module_exports(review, target) {
                if value
                    .is_some_and(|node| common_js_name(review, node, "exports") && exports_linked)
                {
                    continue;
                }
                exports_linked = false;
                handler = value.and_then(|value| {
                    let value = redirects::unparenthesized(value);
                    let binding = literal_property(value, "handler", review.source)??;
                    Some((review.calls.stable_function(binding, writes)?, target))
                });
                continue;
            }
            if let Some((object, Some("handler"))) = review.access(target) {
                if is_module_exports(review, object)
                    || (exports_linked && common_js_name(review, object, "exports"))
                {
                    handler = value.and_then(|value| {
                        Some((review.calls.stable_function(value, writes)?, target))
                    });
                    continue;
                }
            }
        }
        if might_override_export(review, statement, writes, exports_linked) {
            // Only a later direct assignment can restore a proven registration.
            handler = None;
            exports_linked = false;
        }
    }
    handler
}

fn export_write(effect: Node<'_>) -> Option<(Node<'_>, Option<Node<'_>>)> {
    match effect.kind() {
        "assignment_expression" => Some((
            effect.child_by_field_name("left")?,
            effect.child_by_field_name("right"),
        )),
        "augmented_assignment_expression" => Some((effect.child_by_field_name("left")?, None)),
        "update_expression" => Some((effect.child_by_field_name("argument")?, None)),
        "unary_expression"
            if effect
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "delete") =>
        {
            Some((effect.child_by_field_name("argument")?, None))
        }
        _ => None,
    }
}

fn might_override_export<'tree>(
    review: &Review<'tree, '_>,
    statement: Node<'tree>,
    writes: &BindingWrites<'_>,
    exports_linked: bool,
) -> bool {
    let export_object = |mut object| {
        for _ in 0..12 {
            if is_module_exports(review, object)
                || (exports_linked && common_js_name(review, object, "exports"))
            {
                return true;
            }
            let Some(initializer) = review.calls.stable_initializer(object, writes) else {
                return false;
            };
            object = initializer;
        }
        false
    };
    descendants(statement)
        .filter(|node| enclosing_function(*node).is_none())
        .any(|node| {
            if let Some((target, _)) = export_write(node) {
                return is_module_exports(review, target)
                    || common_js_name(review, target, "exports")
                    || review
                        .access(redirects::unparenthesized(target))
                        .is_some_and(|(object, member)| {
                            member.is_none_or(|name| name == "handler") && export_object(object)
                        });
            }
            let Some((object, method)) = node
                .child_by_field_name("function")
                .and_then(|callee| review.calls.member(callee))
            else {
                return false;
            };
            let mutates_object = match text(object, review.source) {
                "Object" => matches!(
                    method,
                    "assign" | "defineProperties" | "defineProperty" | "setPrototypeOf"
                ),
                "Reflect" => matches!(
                    method,
                    "set" | "deleteProperty" | "defineProperty" | "setPrototypeOf"
                ),
                _ => false,
            };
            mutates_object
                && review.calls.unshadowed(object)
                && super::first_argument(node).is_some_and(export_object)
        })
}

fn common_js_name<'tree>(review: &Review<'tree, '_>, value: Node<'tree>, name: &str) -> bool {
    let value = redirects::unparenthesized(value);
    text(value, review.source) == name && review.calls.unshadowed(value)
}

fn is_module_exports<'tree>(review: &Review<'tree, '_>, value: Node<'tree>) -> bool {
    review
        .access(redirects::unparenthesized(value))
        .is_some_and(|(module, member)| {
            member == Some("exports") && common_js_name(review, module, "module")
        })
}

fn event_origin<'tree>(
    review: &Review<'tree, '_>,
    mut value: Node<'tree>,
    input: Node<'tree>,
    events: &[Node<'tree>],
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    let mut origin = value;
    for _ in 0..16 {
        value = redirects::unparenthesized(value);
        if let Some(binding) = review.calls.unique_binding(value) {
            if events.contains(&binding) {
                return Some(if binding == input { origin } else { binding });
            }
            if writes.member_changed(binding, |_| true) {
                return None;
            }
            value = review
                .calls
                .stable_initializer(value, writes)
                .or_else(|| destructured_initializer(review, binding, value))?;
            origin = value;
        } else {
            value = review.access(value)?.0;
        }
    }
    None
}

fn destructured_initializer<'tree>(
    review: &Review<'tree, '_>,
    binding: Node<'tree>,
    use_site: Node<'tree>,
) -> Option<Node<'tree>> {
    let mut pattern = binding.parent()?;
    while matches!(
        pattern.kind(),
        "pair_pattern" | "object_pattern" | "array_pattern"
    ) {
        pattern = pattern.parent()?;
    }
    if pattern.kind() != "variable_declarator" || pattern.end_byte() > use_site.start_byte() {
        return None;
    }
    let container = pattern.parent()?.parent()?;
    let scope = review.calls.binding_scope(use_site)?;
    if container != scope && scope.child_by_field_name("body") != Some(container) {
        return None;
    }
    pattern.child_by_field_name("value")
}
