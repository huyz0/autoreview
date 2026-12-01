use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    delivery, descendants, first_argument, redirects, string_flow, string_literal, text,
    BindingWrites, RequestInputs, Review, Rule, SQL,
};

pub(super) const RULE: Rule = Rule {
    id: "express-request-to-html-response",
    subcategories: &["web.html-output"],
    title: "Express writes request data to an HTML response",
    message: "Render the value through an escaping template or send a structured JSON response with its JSON content type.",
    reference: "https://expressjs.com/en/5x/api/response/#ressend",
    ..SQL
};

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Media {
    #[default]
    Unset,
    Html,
    Other,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
struct ResponseState {
    media: Media,
    status: Option<u16>,
    committed: bool,
    blocked: bool,
}

pub(super) fn finding<'tree>(
    review: &Review<'tree, '_>,
    call: Node<'tree>,
    response: Node<'tree>,
    request: &RequestInputs<'tree>,
    registrations: &[Node<'tree>],
    writes: &BindingWrites<'_>,
) -> Option<AgentFinding> {
    let (_, Some(method @ ("send" | "write" | "end" | "json"))) =
        review.access(call.child_by_field_name("function")?)?
    else {
        return None;
    };
    let chain = delivery::chain(review, call, response, writes)?;
    let args = delivery::arguments(call)?;
    let body = *args.first()?;
    if body.kind() == "spread_element"
        || (matches!(method, "send" | "json") && args.len() != 1)
        || redirects::sent_or_exited_before(review, call, response, writes)
        || only_head_routes(review, registrations)
    {
        return None;
    }
    let states = observe_path(
        review,
        delivery::earlier_statements(call),
        ResponseState::default(),
        response,
        writes,
        12,
    );
    let resolved = delivery::literal_token(review, body, writes);
    let structured = matches!(resolved.kind(), "object" | "array")
        || matches!(request, RequestInputs::Object(binding)
        if review.access(resolved).is_some_and(|(object, field)| {
            review.calls.unique_binding(object) == Some(*binding)
                && matches!(field, Some("query" | "params" | "headers" | "cookies"))
        }));
    if !states.into_iter().any(|mut state| {
        for item in chain.iter().copied() {
            apply_call(review, item, writes, &mut state);
        }
        emits_html(state, method, structured)
    }) {
        return None;
    }
    let origin = body_origin(review, body, request, writes, 24)?;
    Some(review.finding(
        call,
        &RULE,
        "CWE-79",
        std::iter::once(origin).chain(registrations.iter().copied()),
    ))
}

fn emits_html(state: ResponseState, method: &str, structured: bool) -> bool {
    let sends_default_html = state.media == Media::Unset && method == "send" && !structured;
    let sends = matches!(method, "send" | "json");
    !state.blocked
        && !(state.committed && sends)
        && state
            .status
            .is_none_or(|code| !matches!(code, 204 | 304) && !(code == 205 && sends))
        && (sends_default_html || state.media == Media::Html)
        && !(structured && matches!(method, "write" | "end"))
}

fn observe_path<'tree>(
    review: &Review<'tree, '_>,
    statements: impl IntoIterator<Item = Node<'tree>>,
    state: ResponseState,
    response: Node<'tree>,
    writes: &BindingWrites<'_>,
    fuel: u8,
) -> Vec<ResponseState> {
    let mut states = vec![state];
    for statement in statements {
        let mut next = Vec::new();
        for state in states {
            for outcome in observe_branch(review, statement, state, response, writes, fuel) {
                if !next.contains(&outcome) {
                    next.push(outcome);
                }
            }
        }
        if next.len() > 16 {
            return vec![ResponseState {
                media: Media::Unknown,
                ..ResponseState::default()
            }];
        }
        states = next;
    }
    states
}

fn observe_branch<'tree>(
    review: &Review<'tree, '_>,
    statement: Node<'tree>,
    mut state: ResponseState,
    response: Node<'tree>,
    writes: &BindingWrites<'_>,
    fuel: u8,
) -> Vec<ResponseState> {
    if state.blocked {
        return vec![state];
    }
    if statement.kind() == "if_statement" && fuel > 0 {
        let evaluate = |branch: Option<Node<'tree>>| match branch {
            Some(branch) if matches!(branch.kind(), "statement_block" | "else_clause") => {
                observe_path(
                    review,
                    string_flow::meaningful_children(branch),
                    state,
                    response,
                    writes,
                    fuel - 1,
                )
            }
            Some(branch) => observe_path(review, [branch], state, response, writes, fuel - 1),
            None => vec![state],
        };
        let condition = statement
            .child_by_field_name("condition")
            .map(redirects::unparenthesized)
            .map(|node| node.kind());
        let yes = || evaluate(statement.child_by_field_name("consequence"));
        let no = || evaluate(statement.child_by_field_name("alternative"));
        return match condition {
            Some("true") => yes(),
            Some("false" | "null") => no(),
            _ => yes().into_iter().chain(no()).collect(),
        };
    }
    observe_statement(review, statement, response, writes, &mut state);
    vec![state]
}

fn body_origin<'tree>(
    review: &Review<'tree, '_>,
    body: Node<'tree>,
    request: &RequestInputs<'tree>,
    writes: &BindingWrites<'_>,
    fuel: usize,
) -> Option<Node<'tree>> {
    let remaining = fuel.checked_sub(1)?;
    let body = redirects::unparenthesized(body);
    string_flow::origin_with_initializer(
        body,
        remaining,
        &|value| delivery::initializer(review, value, writes),
        &|value, left| {
            let trace = |part| body_origin(review, part, request, writes, left);
            delivery::request_source(review, value, request, writes)
                .or_else(|| delivery::object_property(review, value, writes).and_then(trace))
                .or_else(|| {
                    let operand = redirects::unparenthesized(value);
                    if operand != value {
                        return trace(operand);
                    }
                    match value.kind() {
                        "object" | "array" => {
                            string_flow::meaningful_children(value).find_map(|part| {
                                if part.kind() == "pair" {
                                    part.child_by_field_name("value").and_then(trace)
                                } else {
                                    trace(part)
                                }
                            })
                        }
                        "ternary_expression" => ["consequence", "alternative"]
                            .into_iter()
                            .filter_map(|field| value.child_by_field_name(field))
                            .find_map(trace),
                        "call_expression" => string_conversion(review, value).and_then(trace),
                        _ => None,
                    }
                })
        },
    )
}

fn string_conversion<'tree>(review: &Review<'tree, '_>, value: Node<'tree>) -> Option<Node<'tree>> {
    let callee = value.child_by_field_name("function")?;
    if text(callee, review.source) == "String" && review.calls.unshadowed(callee) {
        return first_argument(value);
    }
    let (object, Some("stringify")) = review.access(callee)? else {
        return None;
    };
    (text(object, review.source) == "JSON" && review.calls.unshadowed(object))
        .then(|| first_argument(value))
        .flatten()
}

fn only_head_routes<'tree>(review: &Review<'tree, '_>, registrations: &[Node<'tree>]) -> bool {
    !registrations.is_empty()
        && registrations.iter().copied().all(|registration| {
            let call = if registration.kind() == "call_expression" {
                Some(registration)
            } else if registration.kind() == "member_expression" {
                registration.parent()
            } else {
                registration.parent().and_then(|args| args.parent())
            };
            call.and_then(|call| call.child_by_field_name("function"))
                .and_then(|callee| review.access(callee))
                .is_some_and(|(_, method)| method == Some("head"))
        })
}

fn observe_statement<'tree>(
    review: &Review<'tree, '_>,
    statement: Node<'tree>,
    response: Node<'tree>,
    writes: &BindingWrites<'_>,
    state: &mut ResponseState,
) {
    if matches!(statement.kind(), "return_statement" | "throw_statement") {
        state.blocked = true;
        return;
    }
    let direct = (statement.kind() == "expression_statement")
        .then(|| string_flow::meaningful_children(statement).next())
        .flatten();
    if let Some(value) = direct {
        if value.kind() == "call_expression" {
            if let Some(chain) = delivery::chain(review, value, response, writes) {
                for call in chain.into_iter().chain([value]) {
                    apply_call(review, call, writes, state);
                }
                if value
                    .child_by_field_name("function")
                    .and_then(|callee| review.access(callee))
                    .is_some_and(|(_, method)| {
                        matches!(
                            method,
                            Some("send" | "json" | "end" | "redirect" | "sendStatus")
                        )
                    })
                {
                    state.blocked = true;
                }
                return;
            }
        }
        if value.kind() == "assignment_expression" {
            let left = value
                .child_by_field_name("left")
                .and_then(|left| review.access(left));
            if let Some((receiver, Some("statusCode"))) = left {
                if redirects::response_receiver(review, receiver, response, "status", writes) {
                    if !state.committed {
                        state.status = value
                            .child_by_field_name("right")
                            .and_then(|right| delivery::number(review, right, writes));
                    }
                    return;
                }
            }
        }
    }
    if !state.committed
        && descendants(statement).any(|node| {
            node.kind() == "call_expression"
                && node
                    .child_by_field_name("function")
                    .and_then(|callee| review.access(callee))
                    .is_some_and(|(_, method)| method.is_some_and(metadata_method))
                && delivery::chain(review, node, response, writes).is_some()
        })
    {
        state.media = Media::Unknown;
        state.status = None;
    }
}

fn metadata_method(method: &str) -> bool {
    matches!(
        method,
        "type"
            | "contentType"
            | "set"
            | "header"
            | "setHeader"
            | "append"
            | "removeHeader"
            | "writeHead"
            | "status"
            | "write"
            | "flushHeaders"
    )
}

fn apply_call<'tree>(
    review: &Review<'tree, '_>,
    call: Node<'tree>,
    writes: &BindingWrites<'_>,
    state: &mut ResponseState,
) {
    let Some((_, Some(method))) = call
        .child_by_field_name("function")
        .and_then(|callee| review.access(callee))
    else {
        return;
    };
    if !metadata_method(method) {
        return;
    }
    let Some(args) = delivery::arguments(call) else {
        return;
    };
    let literal = |value| literal_value(review, value, writes);
    let header_name =
        |value| literal(value).is_some_and(|name| name.eq_ignore_ascii_case("content-type"));
    let media = match (method, args.as_slice()) {
        ("type" | "contentType", [value]) => {
            Some(literal(*value).map_or(Media::Unknown, |mime| mime_media(mime, true)))
        }
        ("removeHeader", [name]) if header_name(*name) => Some(Media::Unset),
        ("set" | "header" | "setHeader" | "append", [name, value]) if header_name(*name) => {
            Some(literal(*value).map_or(Media::Unknown, |mime| {
                mime_media(mime, method != "setHeader")
            }))
        }
        ("set" | "header", [headers]) => object_media(review, *headers, writes, true),
        ("set" | "header" | "setHeader" | "append" | "removeHeader", [name, ..])
            if literal(*name).is_none() =>
        {
            Some(Media::Unknown)
        }
        ("writeHead", [_, headers] | [_, _, headers]) if literal(*headers).is_none() => {
            object_media(review, *headers, writes, false)
        }
        _ => None,
    };
    if state.committed {
        state.blocked |= media.is_some() || method == "writeHead";
        return;
    }
    if let Some(media) = media {
        if method == "append" && matches!(state.media, Media::Html | Media::Other) {
            state.blocked = true;
        }
        state.media = media;
    }
    if matches!(method, "status" | "writeHead") {
        state.status = args
            .first()
            .and_then(|value| delivery::number(review, *value, writes));
    }
    state.committed = matches!(method, "writeHead" | "write" | "flushHeaders");
}

fn literal_value<'source, 'tree>(
    review: &Review<'tree, 'source>,
    value: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<&'source str> {
    let token = delivery::literal_token(review, value, writes);
    string_literal(token, review.source)
        .or_else(|| (token.kind() == "string" && token.named_child_count() == 0).then_some(""))
}

fn object_media<'tree>(
    review: &Review<'tree, '_>,
    object: Node<'tree>,
    writes: &BindingWrites<'_>,
    express_setter: bool,
) -> Option<Media> {
    let root = delivery::literal_token(review, object, writes);
    if let Some(binding) = review.calls.unique_binding(object) {
        if writes.member_changed(binding, |key| {
            root.kind() == "array" || key.eq_ignore_ascii_case("content-type")
        }) {
            return Some(Media::Unknown);
        }
    }
    if !express_setter && root.kind() == "array" {
        let values: Vec<_> = string_flow::meaningful_children(root).collect();
        let (pairs, remainder) = values.as_chunks::<2>();
        if !remainder.is_empty() {
            return Some(Media::Unknown);
        }
        let mut result = None;
        for &[name, value] in pairs {
            match literal_value(review, name, writes) {
                Some(name) if name.eq_ignore_ascii_case("content-type") => {
                    result = Some(
                        literal_value(review, value, writes)
                            .map_or(Media::Unknown, |mime| mime_media(mime, false)),
                    );
                }
                None => result = Some(Media::Unknown),
                _ => {}
            }
        }
        return result;
    }
    if root.kind() != "object" {
        return Some(Media::Unknown);
    }
    let mut result = None;
    for member in string_flow::meaningful_children(root) {
        let Some(key) = member.child_by_field_name("key") else {
            result = Some(Media::Unknown);
            continue;
        };
        if key.kind() == "computed_property_name" {
            result = Some(Media::Unknown);
            continue;
        }
        let name = string_literal(key, review.source).unwrap_or_else(|| text(key, review.source));
        if name.eq_ignore_ascii_case("content-type") {
            let value = member
                .child_by_field_name("value")
                .and_then(|value| literal_value(review, value, writes));
            result = Some(value.map_or(Media::Unknown, |mime| mime_media(mime, express_setter)));
        }
    }
    result
}

fn mime_media(value: &str, extension: bool) -> Media {
    let value = value
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if value.is_empty() {
        return Media::Unset;
    }
    let suffix = value.rsplit('.').next().unwrap_or_default();
    if matches!(value.as_str(), "text/html" | "application/xhtml+xml")
        || (extension && !value.contains('/') && matches!(suffix, "html" | "htm" | "xhtml"))
    {
        Media::Html
    } else {
        Media::Other
    }
}
