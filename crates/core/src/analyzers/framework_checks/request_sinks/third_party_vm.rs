use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    delivery, redirects::unparenthesized, BindingWrites, RequestInputs, Review, Rule, SQL,
};

pub(super) const MODULES: &[&str] = &["sandbox", "vm2"];

pub(super) const SANDBOX: Rule = Rule {
    id: "express-request-to-sandbox-program",
    subcategories: &["injection.code"],
    title: "Express request input becomes sandbox program text",
    message: "Keep the program fixed and pass request values as data through a separate interface.",
    reference: "https://github.com/gf3/sandbox",
    ..SQL
};

pub(super) const VM2: Rule = Rule {
    id: "express-request-to-vm2-program",
    title: "Express request input becomes vm2 program text",
    reference: "https://github.com/patriksimek/vm2",
    ..SANDBOX
};

pub(super) fn has_hint(source: &str) -> bool {
    MODULES.iter().any(|name| source.contains(name))
        && (source.contains("run") || source.contains("VMScript"))
}

pub(super) fn finding<'t>(
    review: &Review<'t, '_>,
    site: Node<'t>,
    request: &RequestInputs<'t>,
    registrations: &[Node<'t>],
    writes: &BindingWrites<'_>,
) -> Option<AgentFinding> {
    let (rule, acquisition) = if site.kind() == "new_expression"
        && review.calls.stable_api_method(site, MODULES, writes) == Some(("vm2", "VMScript"))
    {
        (&VM2, None)
    } else {
        let (receiver, Some("run")) =
            review.access(unparenthesized(site.child_by_field_name("function")?))?
        else {
            return None;
        };
        let receiver = constructed_receiver(review, receiver, writes)?;
        let (module, export) = review.calls.stable_api_method(receiver, MODULES, writes)?;
        if writes.export_member_changed(&[module], export, |name| name == "prototype")
            || (export == "default"
                && writes.namespace_member_changed(&[module], |name| name == "prototype"))
        {
            return None;
        }
        let rule = match (module, export) {
            ("sandbox", "default") => &SANDBOX,
            ("vm2", "VM" | "NodeVM") => &VM2,
            _ => return None,
        };
        (rule, Some(receiver))
    };
    let program = first_program(site)?;
    let mut script = None;
    let source = if rule.id == VM2.id && acquisition.is_some() {
        script = vm2_script(review, program, writes);
        script.and_then(first_program).unwrap_or(program)
    } else {
        program
    };
    if !delivery::unlisted_value_reaches(review, site, source, writes) {
        return None;
    }
    let origin = delivery::code_origin(review, source, writes, &|value| {
        delivery::request_source(review, value, request, writes)
    })?;
    Some(
        review.finding(
            site,
            rule,
            "CWE-94",
            std::iter::once(origin)
                .chain((source != origin).then_some(source))
                .chain(script)
                .chain(acquisition)
                .chain(registrations.iter().copied()),
        ),
    )
}

fn first_program(site: Node<'_>) -> Option<Node<'_>> {
    let args = delivery::arguments(site)?;
    (!args.iter().any(|arg| arg.kind() == "spread_element"))
        .then(|| args.first().copied().map(unparenthesized))?
}

fn constructed_receiver<'t>(
    review: &Review<'t, '_>,
    mut receiver: Node<'t>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'t>> {
    for _ in 0..12 {
        receiver = unparenthesized(receiver);
        if receiver.kind() == "new_expression" {
            return Some(receiver);
        }
        let binding = review.calls.unique_binding(receiver)?;
        if writes.member_changed(binding, |member| member == "run") {
            return None;
        }
        receiver = review.calls.stable_initializer(receiver, writes)?;
    }
    None
}

fn vm2_script<'t>(
    review: &Review<'t, '_>,
    mut value: Node<'t>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'t>> {
    for _ in 0..12 {
        value = unparenthesized(value);
        if value.kind() == "new_expression" {
            return (review.calls.stable_api_method(value, MODULES, writes)
                == Some(("vm2", "VMScript")))
            .then_some(value);
        }
        let binding = review.calls.unique_binding(value)?;
        if writes.member_changed(binding, |_| true) {
            return None;
        }
        value = review.calls.stable_initializer(value, writes)?;
    }
    None
}
