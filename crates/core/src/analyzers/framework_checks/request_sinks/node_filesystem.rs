use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{delivery, files, redirects, string_flow, string_literal, text, BindingWrites};
use super::{RequestInputs, Review, Rule, SQL};

const FS: &[&str] = &["fs", "node:fs"];
const FS_PROMISES: &[&str] = &["fs/promises", "node:fs/promises"];
pub(super) const MODULES: &[&str] = &["fs", "node:fs", "fs/promises", "node:fs/promises"];

pub(super) const RULE: Rule = Rule {
    id: "express-request-to-node-filesystem-path",
    subcategories: &["files.path-selection"],
    title: "Express request data selects a Node filesystem path",
    message: "Map request values to approved paths before calling the Node filesystem API.",
    reference: "https://nodejs.org/api/fs.html",
    ..SQL
};

pub(super) fn has_module_hint(source: &str) -> bool {
    [
        "'fs'",
        "\"fs\"",
        "'node:fs",
        "\"node:fs",
        "'fs/promises'",
        "\"fs/promises\"",
    ]
    .into_iter()
    .any(|specifier| source.contains(specifier))
}

pub(super) fn finding<'tree>(
    review: &Review<'tree, '_>,
    call: Node<'tree>,
    request: &RequestInputs<'tree>,
    registrations: &[Node<'tree>],
    writes: &BindingWrites<'_>,
) -> Option<AgentFinding> {
    let (method, promises) = resolved_method(review, call, writes)?;
    let (name, synchronous) = method
        .strip_suffix("Sync")
        .map_or((method, false), |name| (name, true));
    let stream = matches!(name, "createReadStream" | "createWriteStream");
    if (synchronous && promises) || (stream && (synchronous || promises)) {
        return None;
    }
    let (paths, minimum_args, maximum_args) = match name {
        "readFile" | "createReadStream" | "createWriteStream" => (1, 1, 2),
        "open" => (1, 1, 3),
        "appendFile" | "writeFile" => (1, 2, 3),
        "copyFile" | "cp" => (2, 2, 3),
        "rename" => (2, 2, 2),
        _ => return None,
    };
    let callback = !promises && !synchronous && !stream;
    let extra = usize::from(callback);
    let args = delivery::arguments(call)?;
    if !(minimum_args + extra..=maximum_args + extra).contains(&args.len())
        || args.iter().any(|arg| arg.kind() == "spread_element")
    {
        return None;
    }
    if callback
        && matches!(
            delivery::literal_token(review, *args.last()?, writes).kind(),
            "string"
                | "template_string"
                | "number"
                | "true"
                | "false"
                | "null"
                | "undefined"
                | "regex"
                | "array"
                | "object"
        )
    {
        return None;
    }
    if stream
        && args
            .get(1)
            .is_some_and(|options| !stream_uses_path(review, *options, writes))
    {
        return None;
    }
    if delivery::earlier_statements(call)
        .iter()
        .any(|prior| matches!(prior.kind(), "return_statement" | "throw_statement"))
    {
        return None;
    }
    let mut origins = Vec::new();
    for argument in &args[..paths] {
        if let Some(origin) = files::unapproved_path_origin(
            review,
            call,
            redirects::unparenthesized(*argument),
            request,
            writes,
        ) {
            if !origins.contains(&origin) {
                origins.push(origin);
            }
        }
    }
    (!origins.is_empty()).then(|| {
        review.finding(
            call,
            &RULE,
            "CWE-73",
            origins.into_iter().chain(registrations.iter().copied()),
        )
    })
}

fn resolved_method<'tree, 'review>(
    review: &'review Review<'tree, '_>,
    call: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<(&'review str, bool)> {
    let callee = redirects::unparenthesized(call.child_by_field_name("function")?);
    if let Some((_, method)) = review.calls.resolve_reference(callee, FS) {
        return (stable_reference(review, callee, method, writes)
            && !writes.namespace_member_changed(FS, |field| field == method))
        .then_some((method, false));
    }
    if let Some((_, method)) = review.calls.resolve_reference(callee, FS_PROMISES) {
        return (stable_reference(review, callee, method, writes)
            && stable_promise_method(writes, method))
        .then_some((method, true));
    }
    let (receiver, Some(method)) = review.access(callee)? else {
        return None;
    };
    let receiver = redirects::unparenthesized(receiver);
    let (_, "promises") = review.calls.resolve_reference(receiver, FS)? else {
        return None;
    };
    (stable_reference(review, callee, method, writes)
        && stable_reference(review, receiver, "promises", writes)
        && stable_promise_method(writes, method))
    .then_some((method, true))
}

fn stable_promise_method(writes: &BindingWrites<'_>, method: &str) -> bool {
    !writes.namespace_member_changed(FS, |member| member == "promises")
        && !writes.namespace_member_changed(FS_PROMISES, |member| member == method)
}

fn stable_reference<'tree>(
    review: &Review<'tree, '_>,
    callee: Node<'tree>,
    method: &str,
    writes: &BindingWrites<'_>,
) -> bool {
    if let Some((receiver, Some(_))) = review.access(callee) {
        let receiver = redirects::unparenthesized(receiver);
        // Nested namespace identity is checked separately at the object that supplies it.
        return receiver.kind() != "identifier"
            || review
                .calls
                .unique_reference_binding(receiver)
                .is_some_and(|binding| !writes.member_changed(binding, |field| field == method));
    }
    review
        .calls
        .unique_reference_binding(callee)
        .is_some_and(|binding| !writes.reassigned(binding))
}

fn stream_uses_path<'tree>(
    review: &Review<'tree, '_>,
    mut options: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> bool {
    for _ in 0..12 {
        options = redirects::unparenthesized(options);
        if options.kind() != "identifier" || review.calls.unshadowed(options) {
            break;
        }
        let Some(binding) = review.calls.unique_reference_binding(options) else {
            return false;
        };
        if writes.member_changed(binding, |key| {
            matches!(key, "fd" | "fs" | "windowsHandle" | "__proto__")
        }) {
            return false;
        }
        let Some(initializer) = review.calls.stable_initializer(options, writes) else {
            return false;
        };
        options = initializer;
    }
    if options.kind() == "string" || is_default_option(review, options) {
        return true;
    }
    if options.kind() != "object" {
        return false;
    }
    let mut fd = None;
    let mut fs = None;
    let mut windows_handle = None;
    for property in string_flow::meaningful_children(options) {
        let (key, value) = match property.kind() {
            "shorthand_property_identifier" => (text(property, review.source), Some(property)),
            "pair" | "method_definition" => {
                let Some(key) = property
                    .child_by_field_name("key")
                    .or_else(|| property.child_by_field_name("name"))
                else {
                    return false;
                };
                if key.kind() == "computed_property_name" || text(key, review.source).contains('\\')
                {
                    return false;
                }
                (
                    string_literal(key, review.source).unwrap_or_else(|| text(key, review.source)),
                    property.child_by_field_name("value"),
                )
            }
            _ => return false,
        };
        match key {
            "__proto__" => return false,
            "fd" => fd = Some(value),
            "fs" => fs = Some(value),
            "windowsHandle" => windows_handle = Some(value),
            _ => {}
        }
    }
    [fd, fs, windows_handle]
        .into_iter()
        .flatten()
        .all(|option| {
            option.is_some_and(|value| {
                is_default_option(review, delivery::literal_token(review, value, writes))
            })
        })
}

fn is_default_option<'tree>(review: &Review<'tree, '_>, value: Node<'tree>) -> bool {
    value.kind() == "null"
        || (text(value, review.source) == "undefined" && review.calls.unshadowed(value))
}
