pub(super) mod vm;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::web::node_calls::literal_property;
use super::{
    delivery, redirects, string_flow, string_literal, text, BindingWrites, NodeCalls,
    RequestInputs, Review, Rule, SQL,
};
use redirects::unparenthesized;

pub(super) use vm::{inspect_vm, vm_hint, RULE as VM_RULE};

pub(super) const PACKAGES: &[&str] = &["libxmljs", "libxmljs2"];

pub(super) const REQUEST_RULE: Rule = Rule {
    id: "express-request-to-libxml-entity-expansion",
    subcategories: &["xml.entity-expansion"],
    title: "Express request data reaches libxml with entity substitution enabled",
    message: "Disable entity substitution in the parser configuration used for request XML.",
    reference: "https://libxmljs.github.io/libxmljs/types/XMLParseOptions.html",
    ..SQL
};

pub(super) fn has_package_hint(source: &str) -> bool {
    source.contains("libxmljs")
}

pub(super) fn request_finding<'tree>(
    review: &Review<'tree, '_>,
    call: Node<'tree>,
    request: &RequestInputs<'tree>,
    registrations: &[Node<'tree>],
    writes: &BindingWrites<'_>,
) -> Option<AgentFinding> {
    let (package, method) = review.calls.stable_api_method(call, PACKAGES, writes)?;
    if !parser_method(package, method) {
        return None;
    }
    if delivery::earlier_statements(call)
        .iter()
        .any(|prior| matches!(prior.kind(), "return_statement" | "throw_statement"))
    {
        return None;
    }
    let args = delivery::arguments(call)?;
    let [input, options] = args.as_slice() else {
        return None;
    };
    if !enables_entities(
        &review.calls,
        review.source,
        writes,
        call,
        *options,
        parser_options(package, method),
    ) {
        return None;
    }
    let origin = string_flow::origin_with_initializer(
        *input,
        18,
        &|node| delivery::initializer(review, node, writes),
        &|node, _| {
            delivery::request_source(review, node, request, writes)
                .or_else(|| upload_origin(review, node, request, writes))
        },
    )?;
    Some(
        review.finding(
            call,
            &REQUEST_RULE,
            "CWE-611",
            [origin, *options]
                .into_iter()
                .chain(registrations.iter().copied()),
        ),
    )
}

fn parser_method(package: &str, method: &str) -> bool {
    matches!(method, "parseXml" | "parseXmlString")
        || (package == "libxmljs" && method == "parseXmlAsync")
}

fn parser_options(package: &str, method: &str) -> Wrapper {
    if package == "libxmljs" && method != "parseXmlString" {
        Wrapper::Modern
    } else {
        Wrapper::Legacy
    }
}

#[derive(Clone, Copy)]
enum Wrapper {
    Modern,
    Legacy,
}

fn upload_origin<'tree>(
    review: &Review<'tree, '_>,
    call: Node<'tree>,
    request: &RequestInputs<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    let RequestInputs::Object(request) = request else {
        return None;
    };
    let (buffer, Some("toString")) = review.access(call.child_by_field_name("function")?)? else {
        return None;
    };
    let args = delivery::arguments(call)?;
    if !args.is_empty()
        && !matches!(args.as_slice(), [encoding]
        if matches!(string_literal(*encoding, review.source), Some("utf8" | "utf-8")))
    {
        return None;
    }
    let (file, Some("data")) = review.access(buffer)? else {
        return None;
    };
    let (files, _) = review.access(file)?;
    let (receiver, Some("files")) = review.access(files)? else {
        return None;
    };
    (review.calls.unique_binding(receiver) == Some(*request)
        && !writes.member_changed(*request, |member| member == "files"))
    .then_some(call)
}

fn enables_entities<'tree>(
    calls: &NodeCalls<'tree, '_>,
    source: &str,
    writes: &BindingWrites<'_>,
    call: Node<'tree>,
    options: Node<'tree>,
    wrapper: Wrapper,
) -> bool {
    let Some(object) = calls.options_object(unparenthesized(options), call) else {
        return false;
    };
    enabled_option(calls, source, writes, call, object, wrapper).unwrap_or(false)
}

fn enabled_option<'tree>(
    calls: &NodeCalls<'tree, '_>,
    source: &str,
    writes: &BindingWrites<'_>,
    call: Node<'tree>,
    object: Node<'tree>,
    wrapper: Wrapper,
) -> Option<bool> {
    let noent = literal_boolean(calls, writes, literal_property(object, "noent", source)?)?;
    if matches!(wrapper, Wrapper::Legacy) {
        return Some(noent == Some(true));
    }

    // The deprecated option is consulted first. A defined false value also removes bit 2.
    let replacement = match noent {
        Some(value) => Some(value),
        None => literal_boolean(
            calls,
            writes,
            literal_property(object, "replaceEntities", source)?,
        )?,
    };
    if replacement == Some(false) {
        return Some(false);
    }
    let prior = flags_include_noent(
        calls,
        writes,
        source,
        call,
        literal_property(object, "flags", source)?,
    )?;
    // The wrapper deduplicates the original flag array then appends the boolean flag
    // and sums the values. Appending a second bit 2 therefore clears bit 2.
    Some(prior ^ replacement.unwrap_or(false))
}

fn literal_boolean<'tree>(
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    value: Option<Node<'tree>>,
) -> Option<Option<bool>> {
    let Some(value) = value else {
        return Some(None);
    };
    let value = literal(calls, writes, value);
    match value.kind() {
        "true" => Some(Some(true)),
        "false" | "null" => Some(Some(false)),
        "undefined" if calls.unshadowed(value) => Some(None),
        _ => None,
    }
}

fn flags_include_noent<'tree>(
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    source: &str,
    call: Node<'tree>,
    value: Option<Node<'tree>>,
) -> Option<bool> {
    let Some(value) = value else {
        return Some(false);
    };
    let value = unparenthesized(value);
    let value = if matches!(value.kind(), "identifier" | "shorthand_property_identifier") {
        calls.unescaped_const_initializer(value, call)?
    } else {
        value
    };
    if matches!(value.kind(), "false" | "null")
        || (value.kind() == "undefined" && calls.unshadowed(value))
    {
        return Some(false);
    }
    if value.kind() != "array" {
        return None;
    }
    let mut enabled = false;
    for flag in string_flow::meaningful_children(value) {
        let flag = literal(calls, writes, flag);
        if flag.kind() != "number" {
            return None;
        }
        let number = text(flag, source).parse::<u32>().ok()?;
        if number != 0 && !number.is_power_of_two() {
            return None;
        }
        enabled |= number == 2;
    }
    Some(enabled)
}

fn literal<'tree>(
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
    mut value: Node<'tree>,
) -> Node<'tree> {
    for _ in 0..12 {
        value = unparenthesized(value);
        let Some(initializer) = calls.stable_initializer(value, writes) else {
            break;
        };
        value = initializer;
    }
    value
}
