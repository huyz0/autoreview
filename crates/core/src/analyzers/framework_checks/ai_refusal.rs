use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::ai_output_budget::{node_request, object_fields, SdkRequest, ANTHROPIC, OPENAI};
use super::web::first_argument;
use super::web::node_calls::{unparenthesized, BindingWrites, NodeCalls};
use super::{children, descendants, location, text, Rule};

pub(super) const ANTHROPIC_REFUSAL: Rule = Rule {
    id: "node-anthropic-parse-without-refusal-check",
    category: "correctness",
    subcategories: &["api.response-handling"],
    title: "Anthropic response text is parsed without checking the stop reason",
    message: "Check the message stop reason before parsing the response as JSON, and handle refused or incomplete responses.",
    reference: "https://docs.anthropic.com/en/api/handling-stop-reasons",
};

pub(super) const OPENAI_REFUSAL: Rule = Rule {
    id: "node-openai-parse-without-refusal-check",
    category: "correctness",
    subcategories: &["api.response-handling"],
    title: "OpenAI response content is parsed without checking for refusal",
    message: "Check the selected message's refusal field and that content is available before parsing it as JSON.",
    reference: "https://platform.openai.com/docs/guides/structured-outputs#refusals-with-structured-outputs",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if root.has_error()
        || !source.contains("JSON")
        || !source.contains("parse")
        || ![ANTHROPIC.module[0], OPENAI.module[0]]
            .iter()
            .any(|name| source.contains(name))
    {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    if json_may_be_replaced(root, source, &calls) {
        return Vec::new();
    }
    let modules = [ANTHROPIC.module[0], OPENAI.module[0]];
    let writes = BindingWrites::new(root, &calls, &modules);
    descendants(root)
        .filter(|node| node.kind() == "call_expression")
        .filter_map(|parse| {
            let function = unparenthesized(parse.child_by_field_name("function")?)?;
            let json = member(function, "parse", &calls)?;
            if text(json, source) != "JSON" || !calls.unshadowed(json) {
                return None;
            }
            let (rule, request) = unchecked_parse(parse, source, &calls, &writes)?;
            Some(rule.finding(
                location(path, parse, source),
                vec![location(path, request, source)],
            ))
        })
        .collect()
}

fn unchecked_parse<'tree>(
    parse: Node<'tree>,
    source: &str,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<(&'static Rule, Node<'tree>)> {
    let mut arguments =
        children(parse.child_by_field_name("arguments")?).filter(|node| !node.is_extra());
    let value = unparenthesized(arguments.next()?)?;
    if arguments.next().is_some() {
        return None;
    }
    let parse_statement = direct_statement(parse)?;
    let block = parse_statement.parent()?;
    if std::iter::successors(Some(block), Node::parent).any(|node| node.kind() == "try_statement") {
        return None;
    }

    let value = if value.kind() == "identifier" {
        local_value(value, block, calls, writes)?.0
    } else {
        value
    };
    let (response, sdk, rule) = response_content(value, source, calls)?;
    let (awaited, declaration) = local_value(response, block, calls, writes)?;
    if awaited.kind() != "await_expression" {
        return None;
    }
    let request = unparenthesized(children(awaited).find(|node| !node.is_extra())?)?;
    if request.kind() != "call_expression"
        || request.child_by_field_name("optional_chain").is_some()
    {
        return None;
    }
    stock_request(sdk, request, source, calls, writes)?;

    // Any other local use may check or hand off the response before parsing.
    let response_name = text(response, source);
    let other_use = children(block)
        .skip_while(|statement| *statement != declaration)
        .skip(1)
        .take_while(|statement| statement.start_byte() <= parse_statement.start_byte())
        .flat_map(descendants)
        .any(|node| {
            matches!(node.kind(), "identifier" | "shorthand_property_identifier")
                && node != response
                && text(node, source) == response_name
        });
    (!other_use).then_some((rule, request))
}

fn stock_request<'tree>(
    sdk: &SdkRequest,
    request: Node<'tree>,
    source: &str,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<()> {
    let one_argument = children(request.child_by_field_name("arguments")?)
        .filter(|node| !node.is_extra())
        .count()
        == 1;
    if !one_argument {
        return None;
    }
    let customized = |name: &str| matches!(name, "baseURL" | "fetch" | "httpAgent");
    let (client, options) = node_request(sdk, calls, writes, request, customized)?;
    if let Some(options) = first_argument(client) {
        let options = calls.options_object(options, client)?;
        if object_fields(options, source)?
            .keys()
            .any(|name| customized(name))
        {
            return None;
        }
    }
    let fields = object_fields(options, source)?;
    fields
        .get("stream")
        .is_none_or(|node| node.kind() == "false")
        .then_some(())
}

fn local_value<'tree>(
    reference: Node<'tree>,
    block: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let value = unparenthesized(calls.stable_initializer(reference, writes)?)?;
    let binding = calls.unique_reference_binding(reference)?;
    let declaration = binding.parent()?.parent()?;
    if declaration.parent()? != block
        || declaration.kind() != "lexical_declaration"
        || children(declaration)
            .filter(|node| node.kind() == "variable_declarator")
            .count()
            != 1
        || writes.member_changed(binding, |_| true)
    {
        return None;
    }
    Some((value, declaration))
}

fn direct_statement(mut expression: Node<'_>) -> Option<Node<'_>> {
    let mut statement = expression.parent()?;
    while statement.kind() == "parenthesized_expression" {
        expression = statement;
        statement = statement.parent()?;
    }
    if statement.kind() == "variable_declarator"
        && statement.child_by_field_name("value") == Some(expression)
    {
        return statement
            .parent()
            .filter(|node| node.kind() == "lexical_declaration");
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
    calls: &NodeCalls<'tree, '_>,
) -> Option<(Node<'tree>, &'static SdkRequest, &'static Rule)> {
    let value = unparenthesized(value)?;
    let (response, sdk, rule) = match calls.member(value)?.1 {
        "text" => {
            let block = first_element(member(value, "text", calls)?, source)?;
            (
                member(block, "content", calls)?,
                &ANTHROPIC,
                &ANTHROPIC_REFUSAL,
            )
        }
        "content" => {
            let message = member(member(value, "content", calls)?, "message", calls)?;
            let choice = first_element(message, source)?;
            (member(choice, "choices", calls)?, &OPENAI, &OPENAI_REFUSAL)
        }
        _ => return None,
    };
    (response.kind() == "identifier").then_some((response, sdk, rule))
}

fn member<'tree>(
    value: Node<'tree>,
    expected: &str,
    calls: &NodeCalls<'tree, '_>,
) -> Option<Node<'tree>> {
    let value = unparenthesized(value)?;
    let (receiver, name) = calls.member(value)?;
    (name == expected && value.child_by_field_name("optional_chain").is_none())
        .then(|| unparenthesized(receiver))
        .flatten()
}

fn first_element<'tree>(value: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let value = unparenthesized(value)?;
    (value.kind() == "subscript_expression"
        && value.child_by_field_name("optional_chain").is_none()
        && text(value.child_by_field_name("index")?, source) == "0")
        .then(|| value.child_by_field_name("object"))
        .flatten()
}

fn json_may_be_replaced(root: Node<'_>, source: &str, calls: &NodeCalls<'_, '_>) -> bool {
    descendants(root)
        .filter(|node| node.kind() == "identifier" && text(*node, source) == "JSON")
        .filter(|node| calls.unshadowed(*node))
        .any(|node| {
            let Some(member) = node.parent().filter(|parent| {
                parent.kind() == "member_expression"
                    && parent.child_by_field_name("object") == Some(node)
            }) else {
                return true;
            };
            !member.parent().is_some_and(|parent| {
                parent.kind() == "call_expression"
                    && parent.child_by_field_name("function") == Some(member)
            })
        })
}
