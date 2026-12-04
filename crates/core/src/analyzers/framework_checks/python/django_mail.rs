use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::arguments::{argument_at, call_arguments, plain_string, Argument};
use super::bindings::{scopes, Scope};
use super::compatibility::imported;
use super::{
    children, descendants, django, django_forms, location, objects, single_statement_expression,
    text, unparenthesized, PythonBindings, Rule,
};

pub(super) const REQUEST_HTML: Rule = Rule {
    id: "django-mail-unescaped-request-html",
    category: "security",
    subcategories: &["output.html"],
    title: "Django sends request text as unescaped HTML email",
    message: "Escape the request text for HTML or render it with an autoescaped template before sending the message.",
    reference: "https://docs.djangoproject.com/en/5.2/topics/email/",
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let (_, Scope::Function(function)) = scopes(call).next()? else {
        return None;
    };
    let statement = direct_statement(call)?;
    let body = function.child_by_field_name("body")?;
    if statement.parent() != Some(body) {
        return None;
    }
    let function_name = unparenthesized(call.child_by_field_name("function")?);
    let (value, mode) =
        if stock_target(file, function_name).as_deref() == Some("django.core.mail.send_mail") {
            let (_, named) = call_arguments(file.source, call)?;
            (*named.get("html_message")?, None)
        } else {
            message_html(file, call, statement, function_name)?
        };
    let source = raw_input(file, function, value, statement, 8)?;
    let mut related = vec![location(file.path, source, file.source)];
    related.extend(mode.map(|part| location(file.path, part, file.source)));
    Some(REQUEST_HTML.finding(location(file.path, call, file.source), related))
}

fn message_html<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    statement: Node<'tree>,
    method: Node<'tree>,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    let (receiver, "send") = attribute(method, file.source)? else {
        return None;
    };
    let (positional, named) = call_arguments(file.source, call)?;
    if !positional.is_empty() || !named.is_empty() {
        return None;
    }
    let constructor = objects::local_constructor(file, receiver)?;
    let factory = constructor.child_by_field_name("function")?;
    if !matches!(
        stock_target(file, factory)?.as_str(),
        "django.core.mail.EmailMessage" | "django.core.mail.message.EmailMessage"
    ) {
        return None;
    }
    let (_, named) = call_arguments(file.source, constructor)?;
    if named.contains_key("headers") {
        return None;
    }
    let mut body = match argument_at(constructor, 1, "body", file.source)? {
        Argument::Value(body) => Some(body),
        Argument::Omitted => None,
    };
    let mut mode = None;
    objects::field_writes(file, constructor, receiver, statement, |target, value| {
        let (name, field) = attribute(target, file.source)?;
        match field {
            "content_subtype" => {
                mode = (plain_string(value, file.source) == Some("html")).then_some(value);
            }
            "body" => body = Some(value),
            _ => return None,
        }
        Some(name)
    })?;
    Some((body?, Some(mode?)))
}

fn raw_input<'tree>(
    file: &PythonBindings<'_, 'tree>,
    function: Node<'tree>,
    operand: Node<'tree>,
    send: Node<'tree>,
    depth: usize,
) -> Option<Node<'tree>> {
    let depth = depth.checked_sub(1)?;
    let value = unparenthesized(operand);
    if value.kind() == "identifier" {
        let (initializer, declaration) = file.bindings.value(value)?;
        let binding = declaration.parent()?;
        if binding.parent() != send.parent() {
            return None;
        }
        let name = text(value, file.source);
        let before_send =
            std::iter::successors(binding.next_named_sibling(), Node::next_named_sibling)
                .take_while(|statement| statement.start_byte() <= send.start_byte());
        if before_send.flat_map(descendants).any(|node| {
            node != value
                && node.kind() == "identifier"
                && text(node, file.source) == name
                && !node.parent().is_some_and(|parent| {
                    matches!(parent.kind(), "attribute" | "keyword_argument")
                        && (parent.child_by_field_name("attribute") == Some(node)
                            || parent.child_by_field_name("name") == Some(node))
                })
        }) {
            return None;
        }
        return raw_input(file, function, initializer, send, depth);
    }
    if value.kind() == "binary_operator" && value.child_by_field_name("operator")?.kind() == "+" {
        let left = value.child_by_field_name("left")?;
        let right = value.child_by_field_name("right")?;
        if plain_string(left, file.source).is_some() {
            return raw_input(file, function, right, send, depth);
        }
        if plain_string(right, file.source).is_some() {
            return raw_input(file, function, left, send, depth);
        }
    }
    let (mapping, _) = django_forms::raw_read(file, value)?;
    let (request, "POST" | "GET") = attribute(mapping, file.source)? else {
        return None;
    };
    let parameter = file.unchanged_parameter(request, function)?;
    if request.kind() != "identifier"
        || text(request, file.source) != parameter
        || file.bindings.has_alias_member_write(request)
        || !django::annotated_requests(file, function)
            .iter()
            .any(|(name, _, rest)| *name == parameter && !rest)
    {
        return None;
    }
    let body = function.child_by_field_name("body")?;
    let old_use = children(body)
        .take_while(|statement| statement.start_byte() <= send.start_byte())
        .flat_map(descendants)
        .any(|node| {
            node.kind() == "identifier"
                && node != request
                && text(node, file.source) == parameter
                && !node.parent().is_some_and(|parent| {
                    parent.kind() == "attribute"
                        && parent.child_by_field_name("attribute") == Some(node)
                })
        });
    (!old_use).then_some(value)
}

fn direct_statement(call: Node<'_>) -> Option<Node<'_>> {
    let parent = call.parent()?;
    match parent.kind() {
        "expression_statement" if single_statement_expression(parent)? == call => Some(parent),
        "return_statement" if children(parent).find(|child| !child.is_extra())? == call => {
            Some(parent)
        }
        "assignment" if parent.child_by_field_name("right") == Some(call) => {
            let statement = parent.parent()?;
            (single_statement_expression(statement)? == parent).then_some(statement)
        }
        _ => None,
    }
}

fn stock_target<'tree>(file: &PythonBindings<'_, 'tree>, function: Node<'tree>) -> Option<String> {
    if file.bindings.has_alias_member_write(function) {
        return None;
    }
    imported(file, function)
}

fn attribute<'source, 'tree>(
    node: Node<'tree>,
    source: &'source str,
) -> Option<(Node<'tree>, &'source str)> {
    let node = unparenthesized(node);
    if node.kind() != "attribute" {
        return None;
    }
    Some((
        unparenthesized(node.child_by_field_name("object")?),
        text(node.child_by_field_name("attribute")?, source),
    ))
}

#[cfg(test)]
mod tests {
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn connects_typed_request_text_only_to_effective_html_mail() {
        let source = r#"from django.core.mail import EmailMessage as Message, send_mail
from django.http import HttpRequest
from django.utils.html import conditional_escape

def direct(request: HttpRequest):
    text = request.POST["message"]
    return send_mail("subject", "plain", None, [], html_message="<p>" + text)  # expected

def message(request: HttpRequest):
    text = request.GET.get("message")
    message = Message("subject", body=text)
    outgoing = message
    outgoing.content_subtype = "html"
    return outgoing.send()  # expected

def plaintext(request: HttpRequest):
    text = request.POST["message"]
    message = Message("subject", text)
    message.send()

def escaped(request: HttpRequest):
    text = conditional_escape(request.POST["message"])
    send_mail("subject", "plain", None, [], html_message=text)

def overwritten(request: HttpRequest):
    message = Message("subject", request.POST["message"])
    message.content_subtype = "html"
    message.content_subtype = "plain"
    message.send()

def delegated(request: HttpRequest):
    text = request.POST["message"]
    check_for_html(text)
    send_mail("subject", "plain", None, [], html_message=text)

def local(request, send_mail):
    send_mail("subject", "plain", None, [], html_message=request.POST["message"])
"#;
        let directory = tempfile::tempdir().unwrap();
        let tree = parser_for(Language::Python)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let findings =
            super::super::inspect(directory.path(), "mail_views.py", source, tree.root_node());
        let observed: Vec<_> = findings
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(super::REQUEST_HTML.id))
            .map(|finding| finding.location.range.start_line)
            .collect();
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter(|(_, line)| line.ends_with("# expected"))
            .map(|(i, _)| (i + 1) as u32)
            .collect();
        assert_eq!(observed, expected, "{findings:#?}");
    }
}
