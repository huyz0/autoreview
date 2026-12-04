use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{assigned_in, call_selector, children, descendants, location, text, Input, Rule};
use crate::analyzers::framework_checks::go_cancel::{
    http::qualified, package_calls::string, values::expression,
};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-request-data-in-raw-html-response",
    category: "security",
    subcategories: &["web.xss"],
    title: "Go writes request data into an HTML response without escaping",
    message: "Render request values with html/template so they are escaped for the HTML context.",
    reference: "https://pkg.go.dev/html/template#hdr-Contexts",
};

pub(super) fn finding<'tree>(
    input: &Input<'_>,
    path: &str,
    params: Node<'tree>,
    body: Node<'tree>,
    http: &str,
    packages: Packages<'_>,
) -> Option<AgentFinding> {
    let source = input.source;
    let mut writers = children(params).filter_map(|param| {
        let ty = param.child_by_field_name("type")?;
        qualified(ty, source, http, "ResponseWriter").then_some(())?;
        param.child_by_field_name("name")
    });
    let writer = text(writers.next()?, source);
    if writer == "_"
        || writers.next().is_some()
        || input.addressed.contains(writer)
        || assigned_in(body, writer, source)
        || descendants(body).any(|node| node.kind() == "goto_statement")
    {
        return None;
    }
    let statements = children(body).find(|node| node.kind() == "statement_list")?;
    let mut html = None;
    for statement in children(statements).filter(|node| !node.is_extra()) {
        if !descendants(statement)
            .any(|node| node.kind() == "identifier" && text(node, source) == writer)
        {
            continue;
        }
        let call = statement_call(statement)?;
        if let Some(content_type) = set_content_type(call, source, writer) {
            html = content_type.then_some(call);
            continue;
        }
        let header = html?;
        let read = raw_write(call, input, writer, packages)?;
        let mut anchor = location(path, call, source);
        anchor.snippet = "Raw write to the declared HTML response".into();
        let mut header = location(path, header, source);
        header.snippet = "Response declares an HTML content type".into();
        let mut read = location(path, read, source);
        read.snippet = "Request-derived value".into();
        let mut finding = RULE.finding(anchor, vec![read, header]);
        if let Some(metadata) = &mut finding.meta {
            metadata.insert("cwe".into(), serde_json::json!(["CWE-79"]));
        }
        return Some(finding);
    }
    None
}

#[derive(Clone, Copy)]
pub(super) struct Packages<'source> {
    pub(super) io: Option<&'source str>,
    pub(super) byte_unshadowed: bool,
}

fn statement_call(statement: Node<'_>) -> Option<Node<'_>> {
    let call = match statement.kind() {
        "expression_statement" => children(statement).find(|node| !node.is_extra())?,
        "return_statement" | "assignment_statement" | "short_var_declaration" => {
            let expression_list = match statement.kind() {
                "return_statement" => children(statement).find(|node| !node.is_extra())?,
                _ => statement.child_by_field_name("right")?,
            };
            let mut expressions = children(expression_list).filter(|node| !node.is_extra());
            let call = expressions.next()?;
            if expressions.next().is_some() {
                return None;
            }
            call
        }
        _ => return None,
    };
    expression(call).filter(|node| node.kind() == "call_expression")
}

fn set_content_type(call: Node<'_>, source: &str, writer: &str) -> Option<bool> {
    let (header, "Set") = call_selector(call, source)? else {
        return None;
    };
    let (owner, "Header") = call_selector(header, source)? else {
        return None;
    };
    if owner.kind() != "identifier"
        || text(owner, source) != writer
        || args(header)?.next().is_some()
    {
        return None;
    }
    let mut arguments = args(call)?;
    let key = string(arguments.next()?, source)?;
    let value = arguments.next()?;
    if !key.eq_ignore_ascii_case("Content-Type") || arguments.next().is_some() {
        return None;
    }
    let value = string(value, source)?;
    let media_type = value.split(';').next()?.trim();
    Some(media_type.eq_ignore_ascii_case("text/html"))
}

fn raw_write<'tree>(
    call: Node<'tree>,
    input: &Input<'_>,
    writer: &str,
    packages: Packages<'_>,
) -> Option<Node<'tree>> {
    let (owner, method) = call_selector(call, input.source)?;
    if owner.kind() != "identifier" {
        return None;
    }
    let owner = text(owner, input.source);
    let mut arguments = args(call)?;
    let first = arguments.next()?;
    match method {
        "Write" if owner == writer && packages.byte_unshadowed && arguments.next().is_none() => {
            let cast = expression(first)?;
            if cast.kind() != "type_conversion_expression" {
                return None;
            }
            let ty = cast.child_by_field_name("type")?;
            if ty.kind() != "slice_type"
                || text(ty, input.source)
                    .chars()
                    .filter(|ch| !ch.is_ascii_whitespace())
                    .ne("[]byte".chars())
            {
                return None;
            }
            input.origin(cast.child_by_field_name("operand")?, 0)
        }
        "WriteString" | "Fprintf"
            if first.kind() == "identifier" && text(first, input.source) == writer =>
        {
            let payload = arguments.next()?;
            match method {
                "WriteString" if packages.io == Some(owner) && arguments.next().is_none() => {
                    input.origin(payload, 0)
                }
                "Fprintf" if input.fmt == Some(owner) => {
                    format_origin(input, payload, arguments, 0)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

pub(super) fn format_origin<'tree>(
    input: &Input<'_>,
    format: Node<'tree>,
    arguments: impl Iterator<Item = Node<'tree>>,
    depth: u8,
) -> Option<Node<'tree>> {
    if let Some(format) = string(format, input.source) {
        let mut args = arguments;
        let mut read = None;
        for part in format.split('%').skip(1) {
            if !part.starts_with('s') {
                return None;
            }
            let argument = args.next()?;
            read = read.or_else(|| input.origin(argument, depth + 1));
        }
        (args.next().is_none()).then_some(read).flatten()
    } else {
        input.origin(format, depth + 1)
    }
}

fn args(call: Node<'_>) -> Option<impl Iterator<Item = Node<'_>>> {
    Some(children(call.child_by_field_name("arguments")?).filter(|node| !node.is_extra()))
}
