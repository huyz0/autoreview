use tree_sitter::Node;

use super::super::ai_output_budget::SdkRequest;
use super::arguments::call_arguments;
use super::{
    calls, children, descendants, location, text, unparenthesized, AgentFinding, PythonBindings,
    Rule,
};

pub(super) const LOOP_WITHOUT_EXIT: Rule = Rule {
    id: "python-ai-sdk-call-in-loop-without-exit",
    category: "correctness",
    subcategories: &["api.request-budgets"],
    title: "AI SDK request repeats without a modeled loop exit",
    message:
        "Add a finite iteration budget or a reachable exit for this repeated provider request.",
    reference: "https://docs.python.org/3/reference/compound_stmts.html#the-while-statement",
};

pub(super) fn inspect_unbounded_loop<'tree>(
    file: &PythonBindings<'_, 'tree>,
    node: Node<'tree>,
) -> Option<AgentFinding> {
    if unparenthesized(node.child_by_field_name("condition")?).kind() != "true" {
        return None;
    }
    let body = node.child_by_field_name("body")?;
    if descendants(body).any(|node| {
        matches!(
            node.kind(),
            "break_statement"
                | "continue_statement"
                | "return_statement"
                | "raise_statement"
                | "while_statement"
                | "for_statement"
                | "try_statement"
                | "with_statement"
                | "yield"
                | "function_definition"
                | "class_definition"
        )
    }) {
        return None;
    }
    for statement in children(body).filter(|node| node.kind() == "expression_statement") {
        let Some(expression) = children(statement).find(|node| !node.is_extra()) else {
            continue;
        };
        let expression = if expression.kind() == "assignment" {
            let Some(value) = expression.child_by_field_name("right") else {
                continue;
            };
            value
        } else {
            expression
        };
        let expression = unparenthesized(expression);
        let call = if expression.kind() == "await" {
            let Some(value) = children(expression).find(|node| !node.is_extra()) else {
                continue;
            };
            unparenthesized(value)
        } else {
            expression
        };
        if call.kind() == "call" && is_generation_request(file, call) {
            let mut anchor = location(file.path, call, file.source);
            anchor.snippet = "AI SDK request in a literal while True loop".into();
            let mut loop_start = location(
                file.path,
                node.child_by_field_name("condition")?,
                file.source,
            );
            loop_start.snippet = "Loop condition is always true".into();
            return Some(LOOP_WITHOUT_EXIT.finding(anchor, vec![loop_start]));
        }
    }
    None
}

fn is_generation_request<'tree>(file: &PythonBindings<'_, 'tree>, call: Node<'tree>) -> bool {
    use super::super::ai_output_budget::{ANTHROPIC, OPENAI};

    let providers: &[(&[&str], &[&str])] = &[
        (OPENAI.members, OPENAI.python_constructors),
        (ANTHROPIC.members, ANTHROPIC.python_constructors),
        (
            &["generate_content"],
            &["google.generativeai.GenerativeModel"],
        ),
        (&["models", "generate_content"], &["google.genai.Client"]),
        (
            &["aio", "models", "generate_content"],
            &["google.genai.Client"],
        ),
    ];
    providers
        .iter()
        .any(|(members, constructors)| sdk_initializer(members, constructors, file, call, false).is_some())
}

pub(super) fn inspect<'tree>(
    sdk: &SdkRequest,
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    sdk_initializer(sdk.members, sdk.python_constructors, file, call, false)?;
    let (positional, keywords) = call_arguments(file.source, call)?;
    (positional.is_empty() && !sdk.budget_keys.iter().any(|key| keywords.contains_key(key)))
        .then(|| sdk.finding(file.path, file.source, call))
}

pub(super) fn sdk_initializer<'tree>(
    members: &[&str],
    constructors: &[&str],
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    allow_module_client: bool,
) -> Option<Node<'tree>> {
    let mut client = call.child_by_field_name("function")?;
    for expected in members.iter().rev() {
        let name = text(client.child_by_field_name("attribute")?, file.source);
        if name != *expected {
            return None;
        }
        client = client.child_by_field_name("object")?;
    }
    if file.bindings.has_alias_member_write(client) {
        return None;
    }
    let (initializer, _) = file.bindings.call_origin_in_scope(client, allow_module_client)?;
    let target = file
        .bindings
        .resolve_aliases(initializer.child_by_field_name("function")?)?;
    if target.import.is_none()
        || !constructors.contains(&target.name.as_str())
        || calls::local_module(file.project, file.path, &target.name)
    {
        return None;
    }
    Some(initializer)
}
