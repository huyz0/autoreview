use tree_sitter::Node;

use super::super::ai_output_budget::{SdkRequest, ANTHROPIC, OPENAI};
use super::ai_output_budget::sdk_initializer;
use super::arguments::call_arguments;
use super::{
    calls, descendants, location, text, unparenthesized, AgentFinding, PythonBindings, Rule,
};

pub(super) const ANTHROPIC_REFUSAL: Rule = Rule {
    id: "python-anthropic-parse-without-refusal-check",
    category: "correctness",
    subcategories: &["api.response-handling"],
    title: "Anthropic response text is parsed without checking the stop reason",
    message: "Check the message stop reason before parsing the response as JSON, and handle refused or incomplete responses.",
    reference: "https://docs.anthropic.com/en/api/handling-stop-reasons",
};

pub(super) const OPENAI_REFUSAL: Rule = Rule {
    id: "python-openai-parse-without-refusal-check",
    category: "correctness",
    subcategories: &["api.response-handling"],
    title: "OpenAI response content is parsed without checking for refusal",
    message: "Check the selected message's refusal field and that content is available before parsing it as JSON.",
    reference: "https://platform.openai.com/docs/guides/structured-outputs#refusals-with-structured-outputs",
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    parse: Node<'tree>,
) -> Option<AgentFinding> {
    let target = file
        .bindings
        .resolve_aliases(parse.child_by_field_name("function")?)?;
    if target.name != "json.loads"
        || target.import.is_none()
        || calls::local_module(file.project, file.path, &target.name)
    {
        return None;
    }

    let parse_statement = direct_statement(parse)?;
    let block = parse_statement.parent()?;
    let mut enclosing = Some(block);
    while let Some(node) = enclosing {
        if node.kind() == "try_statement" {
            return None;
        }
        enclosing = node.parent();
    }

    let (positional, keywords) = call_arguments(file.source, parse)?;
    let [value] = positional.as_slice() else {
        return None;
    };
    if !keywords.is_empty() {
        return None;
    }
    let value = unparenthesized(*value);
    let content = if value.kind() == "identifier" {
        let (initializer, declaration) = file.bindings.value_with_module_scope(value)?;
        if declaration.parent()?.parent() != Some(block) {
            return None;
        }
        initializer
    } else {
        value
    };

    let (response, sdk, rule) = response_content(content, file.source)?;
    let (request, declaration) = file.bindings.value_with_module_scope(response)?;
    if declaration.parent()?.parent() != Some(block) {
        return None;
    }
    let declaration = declaration.parent()?;
    let request = unparenthesized(request);
    if request.kind() != "call" {
        return None;
    }
    let initializer = sdk_initializer(sdk.members, sdk.python_constructors, file, request, true)?;
    let constructor = file
        .bindings
        .resolve_aliases(initializer.child_by_field_name("function")?)?;
    if constructor.name.contains(".Async") {
        return None;
    }
    let (positional, options) = call_arguments(file.source, initializer)?;
    if !positional.is_empty() || options.contains_key("base_url") {
        return None;
    }
    let (positional, options) = call_arguments(file.source, request)?;
    if !positional.is_empty()
        || options
            .get("stream")
            .is_some_and(|stream| unparenthesized(*stream).kind() != "false")
    {
        return None;
    }

    // A read or escape between generation and parsing may handle the response in
    // a way this local check cannot prove.
    let response_name = text(response, file.source);
    let has_other_use = super::children(block)
        .skip_while(|statement| *statement != declaration)
        .skip(1)
        .take_while(|statement| statement.start_byte() <= parse_statement.start_byte())
        .flat_map(descendants)
        .any(|node| {
            node.kind() == "identifier"
                && node != response
                && text(node, file.source) == response_name
        });
    if has_other_use {
        return None;
    }

    Some(rule.finding(
        location(file.path, parse, file.source),
        vec![location(file.path, request, file.source)],
    ))
}

fn direct_statement(expression: Node<'_>) -> Option<Node<'_>> {
    let mut expression = expression;
    let mut statement = expression.parent()?;
    while statement.kind() == "parenthesized_expression" {
        expression = statement;
        statement = statement.parent()?;
    }
    if statement.kind() == "assignment"
        && statement.child_by_field_name("right") == Some(expression)
    {
        statement = statement.parent()?;
    }
    matches!(
        statement.kind(),
        "expression_statement" | "return_statement"
    )
    .then_some(statement)
}

fn response_content<'tree>(
    value: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, &'static SdkRequest, &'static Rule)> {
    let value = unparenthesized(value);
    let (response, sdk, rule) = match text(value.child_by_field_name("attribute")?, source) {
        "text" => {
            let block = first_element(value.child_by_field_name("object")?, source)?;
            (
                member(block, "content", source)?,
                &ANTHROPIC,
                &ANTHROPIC_REFUSAL,
            )
        }
        "content" => {
            let message = member(value.child_by_field_name("object")?, "message", source)?;
            let choice = first_element(message, source)?;
            (member(choice, "choices", source)?, &OPENAI, &OPENAI_REFUSAL)
        }
        _ => return None,
    };
    (response.kind() == "identifier").then_some((response, sdk, rule))
}

fn member<'tree>(node: Node<'tree>, name: &str, source: &str) -> Option<Node<'tree>> {
    let node = unparenthesized(node);
    (text(node.child_by_field_name("attribute")?, source) == name)
        .then(|| node.child_by_field_name("object"))
        .flatten()
        .map(unparenthesized)
}

fn first_element<'tree>(node: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let node = unparenthesized(node);
    (node.kind() == "subscript"
        && node
            .children_by_field_name("subscript", &mut node.walk())
            .count()
            == 1
        && text(node.child_by_field_name("subscript")?, source) == "0")
        .then(|| node.child_by_field_name("value"))
        .flatten()
}
