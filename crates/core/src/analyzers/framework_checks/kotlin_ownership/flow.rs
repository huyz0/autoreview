use tree_sitter::Node;

use super::{
    File, MUTABLE_FLOW, Rule, call_arguments, function_for, lambda_call, local_call_binding,
    navigation, next, only_statement, previous, statements,
};
use crate::analyzers::framework_checks::kotlin_syntax::declared_name;

pub(in crate::analyzers::framework_checks) const STARTUP: Rule = Rule {
    id: "kotlin-shared-flow-confirms-unobserved-startup-event",
    category: "correctness",
    subcategories: &["reliability.event-delivery"],
    title: "SharedFlow confirms a startup event that no subscriber receives",
    message: "The fresh SharedFlow has no subscribers and zero replay. tryEmit can return true while discarding this event. Establish a subscriber first or give the startup event an appropriate replay policy.",
    reference: "https://kotlinlang.org/api/kotlinx.coroutines/kotlinx-coroutines-core/kotlinx.coroutines.flow/-mutable-shared-flow/try-emit.html",
};

pub(in crate::analyzers::framework_checks) const UPDATE: Rule = Rule {
    id: "kotlin-state-flow-update-repeats-file-append",
    category: "correctness",
    subcategories: &["reliability.retry"],
    title: "StateFlow update can append the same event more than once",
    message: "The update lambda can run again when a concurrent change wins. Keep the transformation free of observable effects and perform the append after the update completes.",
    reference: "https://kotlinlang.org/api/kotlinx.coroutines/kotlinx-coroutines-core/kotlinx.coroutines.flow/update.html",
};

pub(super) fn inspect<'t>(
    file: &File<'_>,
    call: Node<'t>,
) -> Option<(&'static Rule, Node<'t>, [Node<'t>; 3])> {
    if let Some((emit, related)) = startup_event(file, call) {
        Some((&STARTUP, emit, related))
    } else {
        Some((&UPDATE, call, repeated_append(file, call)?))
    }
}

fn startup_event<'t>(file: &File<'_>, check: Node<'t>) -> Option<(Node<'t>, [Node<'t>; 3])> {
    function_for(check)?;
    let (name, args) = call_arguments(check)?;
    let [emit] = args.as_slice() else {
        return None;
    };
    if file.resolve(name)? != "kotlin.check" {
        return None;
    }
    let (member, args) = call_arguments(*emit)?;
    let [event] = args.as_slice() else {
        return None;
    };
    let (owner, method) = navigation(member)?;
    if file.string(method) != "tryEmit"
        || !matches!(event.kind(), "number_literal" | "string_literal")
    {
        return None;
    }
    let prior = previous(check)?;
    let (flow, _, factory) = local_call_binding(prior)?;
    let (name, args) = call_arguments(factory)?;
    if !file.same_identifier(owner, flow)
        || file.resolve(name)? != "kotlinx.coroutines.flow.MutableSharedFlow"
        || !args.is_empty()
    {
        return None;
    }
    let returned = next(check)?;
    (returned.kind() == "return_expression"
        && file.same_identifier(only_statement(returned)?, flow))
    .then_some((*emit, [prior, check, returned]))
}

fn repeated_append<'t>(file: &File<'_>, update: Node<'t>) -> Option<[Node<'t>; 3]> {
    let function = function_for(update)?;
    let (callee, lambda) = lambda_call(update)?;
    let (owner, method) = navigation(callee)?;
    if file.resolve(method)? != "kotlinx.coroutines.flow.update" {
        return None;
    }
    let parameter = state_flow_parameter(file, function, update, owner)?;
    let append = statements(lambda).next()?;
    let (factory, args) = call_arguments(append)?;
    let (owner, method) = navigation(factory)?;
    let [_, payload, option] = args.as_slice() else {
        return None;
    };
    let (kind, flag) = navigation(*option)?;
    (file.resolve(owner)? == "java.nio.file.Files"
        && file.string(method) == "writeString"
        && payload.kind() == "string_literal"
        && file.resolve(kind)? == "java.nio.file.StandardOpenOption"
        && file.string(flag) == "APPEND")
        .then_some([parameter, method, append])
}

fn state_flow_parameter<'t>(
    file: &File<'_>,
    function: Node<'t>,
    update: Node<'t>,
    owner: Node<'t>,
) -> Option<Node<'t>> {
    if std::iter::successors(previous(update), |node| previous(*node))
        .flat_map(super::descendants)
        .filter_map(declared_name)
        .any(|name| file.same_identifier(name, owner))
    {
        return None;
    }
    let parameters =
        statements(function).find(|node| node.kind() == "function_value_parameters")?;
    let parameter = statements(parameters)
        .find(|node| declared_name(*node).is_some_and(|name| file.same_identifier(name, owner)))?;
    let ty = statements(parameter).find(|node| node.kind() == "user_type")?;
    (file.generic_name(ty)?.0 == MUTABLE_FLOW).then_some(ty)
}
