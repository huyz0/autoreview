use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    delivery, literal_property, redirects, string_flow, string_literal, text, BindingWrites,
    Review, Rule, CONTENT_RULE, DESTINATION_RULE, PLAYWRIGHT_RULE,
};
use crate::analyzers::framework_checks::request_sinks::{enclosing_function, parameter};

const MODULE: &str = "chrome-remote-interface";

pub(in crate::analyzers::framework_checks::request_sinks) const CODE_RULE: Rule = Rule {
    id: "javascript-cdp-input-to-browser-code",
    title: "External input becomes Chrome DevTools Protocol program text",
    reference: "https://chromedevtools.github.io/devtools-protocol/tot/Runtime/",
    ..PLAYWRIGHT_RULE
};

pub(in crate::analyzers::framework_checks::request_sinks) const PRINT_RULE: Rule = Rule {
    id: "javascript-cdp-input-to-print-template",
    title: "External input becomes a DevTools PDF header or footer template",
    message: "Use a fixed print template and HTML-escape untrusted text before inserting it in the template.",
    reference: "https://chromedevtools.github.io/devtools-protocol/tot/Page/#method-printToPDF",
    ..CONTENT_RULE
};

pub(super) fn finding<'tree>(
    review: &Review<'tree, '_>,
    site: Node<'tree>,
    registrations: &[Node<'tree>],
    writes: &BindingWrites<'_>,
    input_origin: &impl Fn(Node<'tree>) -> Option<Node<'tree>>,
) -> Option<AgentFinding> {
    let (receiver, Some(method)) = review.access(site.child_by_field_name("function")?)? else {
        return None;
    };
    if !matches!(
        method,
        "compileScript" | "evaluate" | "navigate" | "setDocumentContent" | "printToPDF"
    ) {
        return None;
    }
    let (domain, acquisition) = domain(review, receiver, method, writes)?;
    let (fields, rule, cwe): (&[_], _, _) = match (domain, method) {
        ("Runtime", "compileScript" | "evaluate") => (&["expression"], &CODE_RULE, "CWE-94"),
        ("Page", "navigate") => (&["url"], &DESTINATION_RULE, "CWE-918"),
        ("Page", "setDocumentContent") => (&["html"], &CONTENT_RULE, "CWE-79"),
        ("Page", "printToPDF") => (
            &["headerTemplate", "footerTemplate"],
            &PRINT_RULE,
            "CWE-116",
        ),
        _ => return None,
    };
    let [argument] = delivery::arguments(site)?.try_into().ok()?;
    let options = review
        .calls
        .options_object(redirects::unparenthesized(argument), site)?;
    if method == "printToPDF" {
        let enabled = literal_property(options, "displayHeaderFooter", review.source)??;
        if delivery::literal_token(review, enabled, writes).kind() != "true" {
            return None;
        }
    }
    let (operand, origin) = fields.iter().find_map(|field| {
        let operand = literal_property(options, field, review.source)??;
        if !delivery::unlisted_value_reaches(review, site, operand, writes) {
            return None;
        }
        let origin = if method == "navigate" {
            redirects::destination::origin(
                review,
                operand,
                &|node| redirects::destination::initializer(review, node, writes),
                input_origin,
                24,
            )?
        } else {
            delivery::code_origin(review, operand, writes, input_origin)?
        };
        Some((operand, origin))
    })?;
    Some(
        review.finding(
            site,
            rule,
            cwe,
            std::iter::once(origin)
                .chain((operand != origin).then_some(operand))
                .chain([acquisition])
                .chain(registrations.iter().copied()),
        ),
    )
}

pub(in crate::analyzers::framework_checks::request_sinks) fn in_callback<'tree>(
    review: &Review<'tree, '_>,
    callback: Node<'tree>,
    owner: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> bool {
    enclosing_function(callback) == Some(owner)
        && callback_acquisition(review, callback, writes).is_some()
}

fn domain<'tree>(
    review: &Review<'tree, '_>,
    mut receiver: Node<'tree>,
    method: &str,
    writes: &BindingWrites<'_>,
) -> Option<(&'static str, Node<'tree>)> {
    for _ in 0..12 {
        receiver = redirects::unparenthesized(receiver);
        if let Some((client, Some(name @ ("Runtime" | "Page")))) = review.access(receiver) {
            return Some((
                domain_name(name)?,
                client_acquisition(review, client, name, writes)?,
            ));
        }
        let binding = review.calls.unique_reference_binding(receiver)?;
        if writes.member_changed(binding, |name| name == method) {
            return None;
        }
        if let Some((name, client)) = destructured_domain(review, receiver, binding) {
            return Some((name, client_acquisition(review, client, name, writes)?));
        }
        receiver = review.calls.stable_initializer(receiver, writes)?;
    }
    None
}

fn destructured_domain<'tree>(
    review: &Review<'tree, '_>,
    reference: Node<'tree>,
    binding: Node<'tree>,
) -> Option<(&'static str, Node<'tree>)> {
    let parent = binding.parent()?;
    let (key, pattern) = match parent.kind() {
        "pair_pattern" if parent.child_by_field_name("value") == Some(binding) => {
            (parent.child_by_field_name("key")?, parent.parent()?)
        }
        "object_pattern" if binding.kind() == "shorthand_property_identifier_pattern" => {
            (binding, parent)
        }
        _ => return None,
    };
    if pattern.kind() != "object_pattern" {
        return None;
    }
    let name = domain_name(
        string_literal(key, review.source).unwrap_or_else(|| text(key, review.source)),
    )?;
    let declaration = pattern.parent()?;
    if declaration.kind() != "variable_declarator"
        || declaration.child_by_field_name("name") != Some(pattern)
        || declaration.end_byte() > reference.start_byte()
        || enclosing_function(declaration) != enclosing_function(reference)
    {
        return None;
    }
    Some((name, declaration.child_by_field_name("value")?))
}

fn domain_name(name: &str) -> Option<&'static str> {
    match name {
        "Runtime" => Some("Runtime"),
        "Page" => Some("Page"),
        _ => None,
    }
}

fn client_acquisition<'tree>(
    review: &Review<'tree, '_>,
    mut value: Node<'tree>,
    domain: &str,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    for _ in 0..12 {
        value = redirects::unparenthesized(value);
        if value.kind() == "await_expression" {
            let call = redirects::unparenthesized(string_flow::meaningful_children(value).next()?);
            let args = delivery::arguments(call)?;
            return (factory_call(review, call, writes)
                && args.len() <= 1
                && args.first().is_none_or(|arg| {
                    review
                        .calls
                        .options_object(redirects::unparenthesized(*arg), call)
                        .is_some()
                }))
            .then_some(call);
        }
        let binding = review.calls.unique_reference_binding(value)?;
        if writes.member_written(binding, |name| name == domain) {
            return None;
        }
        if let Some(callback) = enclosing_function(binding) {
            if parameter(callback, 0) == Some(binding) && !writes.reassigned(binding) {
                return callback_acquisition(review, callback, writes);
            }
        }
        value = delivery::initializer(review, value, writes)?;
    }
    None
}

fn callback_acquisition<'tree>(
    review: &Review<'tree, '_>,
    callback: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    let arguments = callback.parent()?;
    let call = arguments.parent()?;
    if arguments.kind() != "arguments" || !factory_call(review, call, writes) {
        return None;
    }
    let args = delivery::arguments(call)?;
    (args.last() == Some(&callback)
        && (args.len() == 1
            || args.len() == 2
                && review
                    .calls
                    .options_object(redirects::unparenthesized(args[0]), call)
                    .is_some()))
    .then_some(call)
}

fn factory_call<'tree>(
    review: &Review<'tree, '_>,
    call: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> bool {
    if call.kind() != "call_expression" {
        return false;
    }
    let Some(mut factory) = call.child_by_field_name("function") else {
        return false;
    };
    for _ in 0..12 {
        factory = redirects::unparenthesized(factory);
        let binding = review.calls.unique_reference_binding(factory);
        if binding.is_some_and(|binding| writes.reassigned(binding)) {
            return false;
        }
        if review.calls.esm_default_import(factory, MODULE).is_some()
            || (review.calls.namespace_module(factory, &[MODULE]).is_some()
                && binding.is_none_or(|binding| {
                    binding
                        .parent()
                        .is_none_or(|parent| parent.kind() != "namespace_import")
                }))
        {
            return true;
        }
        let Some(initializer) = review.calls.stable_initializer(factory, writes) else {
            return false;
        };
        factory = initializer;
    }
    false
}
