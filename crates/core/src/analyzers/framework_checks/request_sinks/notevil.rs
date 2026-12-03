use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    delivery, libxml::vm, preceding_statement, redirects::unparenthesized, string_flow,
    BindingWrites, NodeCalls, Review, Rule, SQL,
};
use crate::analyzers::framework_checks::{
    descendants, text,
    web::{node_calls::literal_property, node_vm},
};

const PACKAGE: &str = "notevil";
const TRACKED: &[&str] = &[PACKAGE, "vm", "node:vm"];

pub(super) const RULE: Rule = Rule {
    id: "javascript-notevil-nonliteral-program",
    subcategories: &["injection.code"],
    title: "A nonliteral program reaches the notevil evaluator",
    message: "Select a fixed program and pass variable input as data through a separate interface.",
    reference: "https://github.com/mmckegg/notevil",
    ..SQL
};

pub(super) fn inspect<'t>(review: &Review<'t, '_>, root: Node<'t>) -> Vec<AgentFinding> {
    let writes = BindingWrites::new(root, &review.calls, TRACKED);
    let mut parser = parser_for(Language::JavaScript);
    descendants(root)
        .filter(|node| node.kind() == "call_expression")
        .filter_map(|call| {
            if review.calls.stable_default_call(call, PACKAGE, &writes)
                || review
                    .calls
                    .stable_api_method(call, &[PACKAGE], &writes)
                    .is_some()
            {
                let argument = first_program(call)?;
                return (!fixed_program(argument, &review.calls, &writes, review.source, 16)
                    && delivery::unlisted_value_reaches(review, call, argument, &writes))
                .then(|| review.finding(call, &RULE, "CWE-95", [argument]));
            }
            let invocation = node_vm::invocation(&review.calls, call, &writes)?;
            if !matches!(
                invocation.method,
                node_vm::Method::RunInContext | node_vm::Method::RunInNewContext
            ) || !invocation
                .arguments
                .iter()
                .skip(2)
                .all(|option| inert_options(*option, review, &writes))
            {
                return None;
            }
            let (program, context) = vm::program_and_context(review, call, &writes)?;
            let code = vm::decode(program, review.source)?;
            let tree = parser.as_mut()?.parse(&code, None)?;
            let root = tree.root_node();
            if root.has_error() {
                return None;
            }
            let inner = NodeCalls::new(root, &code);
            let inner_writes = BindingWrites::new(root, &inner, &[]);
            let changed = vm::modified_globals(root, &code, &inner)?;
            let binding = descendants(root)
                .filter(|node| node.kind() == "call_expression" && potentially_executed(*node))
                .find_map(|inner_call| {
                    let callee = unparenthesized(inner_call.child_by_field_name("function")?);
                    let name = text(callee, &code);
                    if callee.kind() != "identifier"
                        || !inner.unshadowed(callee)
                        || changed.contains(name)
                        || fixed_program(
                            first_program(inner_call)?,
                            &inner,
                            &inner_writes,
                            &code,
                            16,
                        )
                    {
                        return None;
                    }
                    let object = vm::context_object(review, call, context, name, &writes)
                        .or_else(|| in_place_context(review, call, context, name, &writes))?;
                    let argument = unparenthesized(first_program(inner_call)?);
                    if argument.kind() == "identifier" && inner.unshadowed(argument) {
                        let key = text(argument, &code);
                        if !changed.contains(key)
                            && vm::context_object(review, call, context, key, &writes)
                                .or_else(|| in_place_context(review, call, context, key, &writes))
                                .and_then(|object| {
                                    literal_property(object, key, review.source).flatten()
                                })
                                .is_some_and(|value| {
                                    fixed_program(value, &review.calls, &writes, review.source, 16)
                                })
                        {
                            return None;
                        }
                    }
                    let value = literal_property(object, name, review.source)??;
                    let resolved = review
                        .calls
                        .stable_api_reference(value, &[PACKAGE], &writes)
                        .is_some()
                        || review
                            .calls
                            .esm_default_import(value, PACKAGE)
                            .is_some_and(|binding| !writes.reassigned(binding));
                    resolved.then_some(value)
                })?;
            Some(review.finding(call, &RULE, "CWE-95", [program, binding]))
        })
        .collect()
}

fn first_program(node: Node<'_>) -> Option<Node<'_>> {
    let value = string_flow::meaningful_children(node.child_by_field_name("arguments")?).next()?;
    (value.kind() != "spread_element").then_some(value)
}

fn potentially_executed(mut node: Node<'_>) -> bool {
    while let Some(owner) = node.parent() {
        if super::is_function(owner)
            || matches!(
                owner.kind(),
                "generator_function" | "generator_function_declaration"
            )
        {
            return false;
        }
        if owner.kind() == "if_statement" {
            let condition = owner.child_by_field_name("condition").map(unparenthesized);
            let skipped = match condition.map(|condition| condition.kind()) {
                Some("false") => owner.child_by_field_name("consequence"),
                Some("true") => owner.child_by_field_name("alternative"),
                _ => None,
            };
            if skipped == Some(node) {
                return false;
            }
        }
        node = owner;
    }
    true
}

fn inert_options<'t>(
    option: Node<'t>,
    review: &Review<'t, '_>,
    writes: &BindingWrites<'_>,
) -> bool {
    option.kind() == "object"
        && string_flow::meaningful_children(option).all(|property| {
            property.kind() == "pair"
                && property
                    .child_by_field_name("key")
                    .is_some_and(|key| matches!(key.kind(), "property_identifier" | "string"))
                && property.child_by_field_name("value").is_some_and(|value| {
                    fixed_program(value, &review.calls, writes, review.source, 12)
                })
        })
}

fn fixed_program<'t>(
    value: Node<'t>,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
    source: &str,
    fuel: usize,
) -> bool {
    let Some(fuel) = fuel.checked_sub(1) else {
        return false;
    };
    let value = unparenthesized(value);
    let fixed = |part| fixed_program(part, calls, writes, source, fuel);
    match value.kind() {
        "string" | "number" | "true" | "false" | "null" => true,
        "template_string" => string_flow::meaningful_children(value).all(|part| {
            part.kind() != "template_substitution"
                || string_flow::meaningful_children(part)
                    .next()
                    .is_some_and(fixed)
        }),
        "identifier" => calls.stable_initializer(value, writes).is_some_and(fixed),
        "binary_expression"
            if value
                .child_by_field_name("operator")
                .is_some_and(|op| text(op, source) == "+") =>
        {
            ["left", "right"]
                .into_iter()
                .all(|field| value.child_by_field_name(field).is_some_and(fixed))
        }
        _ => false,
    }
}

fn in_place_context<'t>(
    review: &Review<'t, '_>,
    call: Node<'t>,
    context: vm::Context<'t>,
    name: &str,
    writes: &BindingWrites<'_>,
) -> Option<Node<'t>> {
    let vm::Context::Contextified(context) = context else {
        return None;
    };
    let statement = call
        .parent()
        .filter(|node| matches!(node.kind(), "expression_statement" | "return_statement"))?;
    let previous = preceding_statement(call)?;
    if previous.parent() != statement.parent() || previous.kind() != "expression_statement" {
        return None;
    }
    let setup = string_flow::meaningful_children(previous).next()?;
    let (_, "createContext") = review
        .calls
        .stable_api_method(setup, node_vm::MODULES, writes)?
    else {
        return None;
    };
    let args = delivery::arguments(setup)?;
    let [target] = args.as_slice() else {
        return None;
    };
    let target = *target;
    let binding = review.calls.unique_binding(context)?;
    if review.calls.unique_binding(target) != Some(binding)
        || writes.member_changed(binding, |member| member == "__proto__" || member == name)
    {
        return None;
    }
    review.calls.options_object(target, setup)
}
