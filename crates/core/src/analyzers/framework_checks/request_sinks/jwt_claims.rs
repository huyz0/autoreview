use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    delivery, descendants, enclosing_function, redirects, string_flow::meaningful_children,
    string_literal, text, BindingWrites, RequestInputs, Review, Rule, SQL,
};
use crate::analyzers::framework_checks::{
    node_security::falsy_verification_key,
    web::{node_calls::literal_property, reachable_literal_branch},
};

pub(super) const MODULES: &[&str] = &["jsonwebtoken"];

pub(super) const RULE: Rule = Rule {
    id: "node-jsonwebtoken-unverified-auth-claims",
    subcategories: &["auth.token-validation"],
    title: "Express trusts claims decoded from an unverified JWT",
    message: "Verify the token with the issuer’s trusted key before using its claims to set request identity or decide access.",
    reference: "https://github.com/auth0/node-jsonwebtoken#jwtdecodetoken--options",
    ..SQL
};

pub(super) fn inspect<'tree>(
    review: &Review<'tree, '_>,
    handler: Node<'tree>,
    body: Node<'tree>,
    request: &RequestInputs<'tree>,
    response: Option<Node<'tree>>,
    registrations: &[Node<'tree>],
    writes: &BindingWrites<'_>,
) -> Vec<AgentFinding> {
    descendants(body)
        .filter_map(|sink| {
            let input = match sink.kind() {
                "assignment_expression" => {
                    let RequestInputs::Object(request) = request else {
                        return None;
                    };
                    let (receiver, Some("user" | "auth")) =
                        review.access(sink.child_by_field_name("left")?)?
                    else {
                        return None;
                    };
                    if review.calls.unique_binding(receiver) != Some(*request) {
                        return None;
                    }
                    sink.child_by_field_name("right")?
                }
                "if_statement" => {
                    let response = response?;
                    if !["consequence", "alternative"]
                        .into_iter()
                        .filter_map(|field| sink.child_by_field_name(field))
                        .any(|branch| rejects_request(review, branch, response, writes))
                    {
                        return None;
                    }
                    sink.child_by_field_name("condition")?
                }
                _ => return None,
            };
            if enclosing_function(sink) != Some(handler) || !reachable_literal_branch(sink) {
                return None;
            }
            let (decode, origin) = decoded_claim(review, input, writes, 16, &|decode| {
                let token = delivery::arguments(decode)?.first().copied()?;
                let origin = request_token(review, token, request, writes, 12)?;
                (!verified_before(review, sink, token, writes)).then_some((decode, origin))
            })?;
            let mut finding = review.finding(
                sink,
                &RULE,
                "CWE-347",
                [decode, origin]
                    .into_iter()
                    .chain(registrations.iter().copied()),
            );
            finding.location.snippet = "Express authentication or authorization decision".into();
            if let Some(related) = &mut finding.related_locations {
                if let Some(decode) = related.first_mut() {
                    decode.snippet = "jsonwebtoken decode call".into();
                }
            }
            Some(finding)
        })
        .collect()
}

fn rejects_request<'tree>(
    review: &Review<'tree, '_>,
    mut branch: Node<'tree>,
    response: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> bool {
    (|| {
        while matches!(branch.kind(), "else_clause" | "statement_block") {
            let mut children = meaningful_children(branch);
            branch = children.next()?;
            if children.next().is_some() {
                return None;
            }
        }
        if !matches!(branch.kind(), "return_statement" | "expression_statement") {
            return None;
        }
        let call = redirects::unparenthesized(meaningful_children(branch).next()?);
        let (receiver, Some(method)) = review.access(call.child_by_field_name("function")?)? else {
            return None;
        };
        let (status, response_ref, api) = match method {
            "sendStatus" => (call, receiver, method),
            "end" | "json" | "send" => {
                let status = redirects::unparenthesized(receiver);
                let (receiver, Some("status")) =
                    review.access(status.child_by_field_name("function")?)?
                else {
                    return None;
                };
                (status, receiver, "status")
            }
            _ => return None,
        };
        let args = delivery::arguments(status)?;
        Some(
            args.len() == 1
                && matches!(text(args[0], review.source), "401" | "403")
                && redirects::response_receiver(review, response_ref, response, api, writes)
                && !redirects::status_alias_changed(review, call, response, method, writes),
        )
    })() == Some(true)
}

fn decoded_claim<'tree>(
    review: &Review<'tree, '_>,
    value: Node<'tree>,
    writes: &BindingWrites<'_>,
    fuel: u8,
    accept_decode: &impl Fn(Node<'tree>) -> Option<(Node<'tree>, Node<'tree>)>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let fuel = fuel.checked_sub(1)?;
    let value = redirects::unparenthesized(value);
    let trace = |node| decoded_claim(review, node, writes, fuel, accept_decode);
    match value.kind() {
        "call_expression"
            if review.calls.stable_api_method(value, MODULES, writes)
                == Some(("jsonwebtoken", "decode")) =>
        {
            accept_decode(value)
        }
        "identifier" | "shorthand_property_identifier" => {
            let binding = review.calls.unique_binding(value)?;
            if writes.member_changed(binding, |_| true) {
                return None;
            }
            trace(review.calls.stable_initializer(value, writes)?)
        }
        "member_expression" | "subscript_expression" => trace(value.child_by_field_name("object")?),
        "object" => meaningful_children(value).find_map(|field| match field.kind() {
            "shorthand_property_identifier" => trace(field),
            "pair" => trace(field.child_by_field_name("value")?),
            _ => None,
        }),
        "unary_expression" if value.child_by_field_name("operator")?.kind() == "!" => {
            trace(value.child_by_field_name("argument")?)
        }
        "binary_expression"
            if matches!(
                value.child_by_field_name("operator")?.kind(),
                "===" | "!==" | "==" | "!=" | "&&" | "||" | "??" | ">" | ">=" | "<" | "<="
            ) =>
        {
            let left = redirects::unparenthesized(value.child_by_field_name("left")?);
            let operator = value.child_by_field_name("operator")?.kind();
            if matches!(
                (left.kind(), operator),
                ("false", "&&") | ("true", "||" | "??") | ("false", "??")
            ) {
                return None;
            }
            trace(left).or_else(|| trace(value.child_by_field_name("right")?))
        }
        _ => None,
    }
}

fn request_token<'tree>(
    review: &Review<'tree, '_>,
    value: Node<'tree>,
    request: &RequestInputs<'tree>,
    writes: &BindingWrites<'_>,
    fuel: u8,
) -> Option<Node<'tree>> {
    let fuel = fuel.checked_sub(1)?;
    let value = redirects::unparenthesized(value);
    if let Some(origin) = delivery::request_source(review, value, request, writes) {
        return Some(origin);
    }
    let part = match value.kind() {
        "identifier" => review.calls.stable_initializer(value, writes)?,
        "subscript_expression" if value.child_by_field_name("index")?.kind() == "number" => {
            value.child_by_field_name("object")?
        }
        "call_expression" => {
            let (
                receiver,
                Some("slice" | "substring" | "split" | "trim" | "trimStart" | "trimEnd"),
            ) = review.access(value.child_by_field_name("function")?)?
            else {
                return None;
            };
            let args = delivery::arguments(value)?;
            if args
                .iter()
                .any(|arg| !matches!(arg.kind(), "number" | "string"))
            {
                return None;
            }
            receiver
        }
        _ => return None,
    };
    request_token(review, part, request, writes, fuel)
}

fn verified_before<'tree>(
    review: &Review<'tree, '_>,
    sink: Node<'tree>,
    token: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> bool {
    let Some(identity) = token_identity(review, token, writes) else {
        return false;
    };
    delivery::earlier_statements(sink)
        .into_iter()
        .any(|statement| {
            let values: Vec<_> = match statement.kind() {
                "expression_statement" => meaningful_children(statement).take(1).collect(),
                "lexical_declaration" | "variable_declaration" => meaningful_children(statement)
                    .filter_map(|declaration| declaration.child_by_field_name("value"))
                    .collect(),
                _ => return false,
            };
            values.into_iter().any(|value| {
                let value = redirects::unparenthesized(value);
                let value = if value.kind() == "await_expression" {
                    let Some(child) = meaningful_children(value).next() else {
                        return false;
                    };
                    redirects::unparenthesized(child)
                } else {
                    value
                };
                if review.calls.stable_api_method(value, MODULES, writes)
                    != Some(("jsonwebtoken", "verify"))
                {
                    return false;
                }
                let Some(args) = delivery::arguments(value) else {
                    return false;
                };
                let [candidate, key, options @ ..] = args.as_slice() else {
                    return false;
                };
                if args.iter().any(|arg| arg.kind() == "spread_element")
                    || falsy_verification_key(*key, &review.calls, writes, review.source)
                    || token_identity(review, *candidate, writes).as_ref() != Some(&identity)
                {
                    return false;
                }
                match options {
                    [] => true,
                    [options] => {
                        review
                            .calls
                            .options_object(*options, value)
                            .is_some_and(|options| {
                                match literal_property(options, "algorithms", review.source) {
                                    Some(None) => true,
                                    Some(Some(list)) if list.kind() == "array" => {
                                        meaningful_children(list).all(|item| {
                                            string_literal(item, review.source)
                                                .is_some_and(|algorithm| algorithm != "none")
                                        })
                                    }
                                    _ => false,
                                }
                            })
                    }
                    _ => false,
                }
            })
        })
}

fn token_identity<'tree, 'review>(
    review: &'review Review<'tree, '_>,
    mut value: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<(Node<'tree>, Vec<&'review str>)> {
    let mut fields = Vec::new();
    for _ in 0..16 {
        value = redirects::unparenthesized(value);
        if let Some((receiver, Some(field))) = review.access(value) {
            fields.push(field);
            value = receiver;
            continue;
        }
        let binding = review.calls.unique_binding(value)?;
        if writes.member_changed(binding, |key| {
            fields.last().is_some_and(|field| *field == key)
        }) {
            return None;
        }
        if let Some(initializer) = review.calls.stable_initializer(value, writes) {
            let initializer = redirects::unparenthesized(initializer);
            if matches!(
                initializer.kind(),
                "identifier" | "member_expression" | "subscript_expression"
            ) {
                value = initializer;
                continue;
            }
        }
        return Some((binding, fields));
    }
    None
}
