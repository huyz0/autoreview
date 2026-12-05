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

pub(in crate::analyzers::framework_checks) const COMPLETION_EMISSION: Rule = Rule {
    id: "kotlin-flow-on-completion-emits-after-failure",
    category: "correctness",
    subcategories: &["reliability.error-handling"],
    title: "Flow onCompletion tries to emit from a failed flow",
    message: "The onCompletion collector rejects emissions after the upstream flow fails or is cancelled. A catch operator can emit a fallback for the intended upstream failure.",
    reference: "https://kotlinlang.org/api/kotlinx.coroutines/kotlinx-coroutines-core/kotlinx.coroutines.flow/on-completion.html",
};

pub(super) fn inspect<'t>(
    file: &File<'_>,
    call: Node<'t>,
) -> Option<(&'static Rule, Node<'t>, [Node<'t>; 3])> {
    if let Some((emit, related)) = startup_event(file, call) {
        Some((&STARTUP, emit, related))
    } else if let Some(related) = repeated_append(file, call) {
        Some((&UPDATE, call, related))
    } else {
        let (emit, related) = failed_completion(file, call)?;
        Some((&COMPLETION_EMISSION, emit, related))
    }
}

fn startup_event<'t>(file: &File<'_>, check: Node<'t>) -> Option<(Node<'t>, [Node<'t>; 3])> {
    function_for(check)?;
    let (name, args) = call_arguments(check)?;
    let [emit] = args.try_into().ok()?;
    if file.resolve(name)? != "kotlin.check" {
        return None;
    }
    let (member, args) = call_arguments(emit)?;
    let [event]: [Node<'t>; 1] = args.try_into().ok()?;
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
    .then_some((emit, [prior, check, returned]))
}

fn repeated_append<'t>(file: &File<'_>, update: Node<'t>) -> Option<[Node<'t>; 3]> {
    let function = function_for(update)?;
    let (callee, lambda) = lambda_call(update)?;
    let (owner, method) = navigation(callee)?;
    if file.resolve(method)? != "kotlinx.coroutines.flow.update" {
        return None;
    }
    let parameter = flow_parameter(file, function, update, owner, MUTABLE_FLOW)?;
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

fn flow_parameter<'t>(
    file: &File<'_>,
    function: Node<'t>,
    update: Node<'t>,
    owner: Node<'t>,
    expected: &str,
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
    (file.generic_name(ty)?.0 == expected).then_some(ty)
}

fn failed_completion<'t>(
    file: &File<'_>,
    completion: Node<'t>,
) -> Option<(Node<'t>, [Node<'t>; 3])> {
    let declaration = completion.parent()?;
    let function = function_for(declaration)?;
    let (_, _, initializer) = local_call_binding(declaration)?;
    if initializer != completion || file.declarations.contains("emit") {
        return None;
    }
    let (callee, lambda) = lambda_call(completion)?;
    let (owner, method) = navigation(callee)?;
    if file.resolve(method)? != "kotlinx.coroutines.flow.onCompletion" {
        return None;
    }
    let source = flow_parameter(
        file,
        function,
        declaration,
        owner,
        "kotlinx.coroutines.flow.Flow",
    )?;
    let [parameter, branch]: [Node<'t>; 2] =
        statements(lambda).collect::<Vec<_>>().try_into().ok()?;
    let cause = declared_name(only_statement(parameter)?)?;
    let (emit, condition) = failure_branch(file, branch, cause)?;
    Some((emit, [source, completion, condition]))
}

fn failure_branch<'t>(
    file: &File<'_>,
    branch: Node<'t>,
    cause: Node<'t>,
) -> Option<(Node<'t>, Node<'t>)> {
    let condition = branch.child_by_field_name("condition")?;
    let [guard, body]: [Node<'t>; 2] = statements(branch).collect::<Vec<_>>().try_into().ok()?;
    if branch.kind() != "if_expression"
        || guard != condition
        || condition.child_by_field_name("operator")?.kind() != "!="
        || !file.same_identifier(condition.child_by_field_name("left")?, cause)
        || file.string(condition.child_by_field_name("right")?) != "null"
    {
        return None;
    }
    let emit = if body.kind() == "block" {
        only_statement(body)?
    } else {
        body
    };
    let (callee, args) = call_arguments(emit)?;
    (file.string(callee) == "emit"
        && matches!(args.as_slice(), [payload] if payload.kind() == "string_literal"))
    .then_some((emit, condition))
}
