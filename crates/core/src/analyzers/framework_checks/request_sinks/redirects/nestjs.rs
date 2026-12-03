use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    destination, is_function, meaningful_children, BindingWrites, Review, RULE as EXPRESS,
};
use crate::analyzers::framework_checks::{descendants, nestjs_cors::object_value, Rule};

const COMMON: &str = "@nestjs/common";

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "typescript-nestjs-request-derived-redirect",
    title: "NestJS request data can select an external redirect destination",
    message: "Return a fixed route or validate the exact destination against an approved list before returning the redirect URL.",
    reference: "https://docs.nestjs.com/controllers#redirection",
    ..EXPRESS
};

pub(in crate::analyzers::framework_checks::request_sinks) fn inspect<'t>(
    review: &Review<'t, '_>,
    root: Node<'t>,
) -> Vec<AgentFinding> {
    let writes = BindingWrites::new(root, &review.calls, &[COMMON]);
    let decorator = |node| {
        let call = meaningful_children(node).next()?;
        let (module, member) = review.calls.stable_api_method(call, &[COMMON], &writes)?;
        (module == COMMON).then_some(member)
    };
    descendants(root)
        .filter(|node| node.kind() == "return_statement")
        .filter_map(|ret| {
            let method = std::iter::successors(ret.parent(), Node::parent).find(|node| {
                is_function(*node)
                    || matches!(
                        node.kind(),
                        "generator_function" | "generator_function_declaration"
                    )
            })?;
            if method.kind() != "method_definition"
                || method
                    .parent()
                    .is_none_or(|node| node.kind() != "class_body")
            {
                return None;
            }
            let redirect =
                std::iter::successors(method.prev_named_sibling(), Node::prev_named_sibling)
                    .take_while(|node| matches!(node.kind(), "comment" | "decorator"))
                    .find(|node| {
                        node.kind() == "decorator" && decorator(*node) == Some("Redirect")
                    })?;
            let object = destination::unparenthesized(meaningful_children(ret).next()?);
            let target = object_value(object, "url", review.source)?;
            let initialize = |node| {
                let binding = review.calls.unique_binding(node)?;
                if writes.member_changed(binding, |member| {
                    matches!(
                        member,
                        "href"
                            | "host"
                            | "hostname"
                            | "protocol"
                            | "port"
                            | "origin"
                            | "toString"
                            | "valueOf"
                    )
                }) {
                    return None;
                }
                review.calls.stable_initializer(node, &writes)
            };
            let direct = |value| {
                let binding = review.calls.unique_binding(value)?;
                let parameter = binding.parent()?;
                if !matches!(
                    parameter.kind(),
                    "required_parameter" | "optional_parameter"
                ) || parameter.child_by_field_name("pattern") != Some(binding)
                    || parameter.parent()?.parent() != Some(method)
                    || writes.reassigned(binding)
                {
                    return None;
                }
                meaningful_children(parameter)
                    .any(|node| {
                        node.kind() == "decorator"
                            && matches!(decorator(node), Some("Query" | "Param"))
                    })
                    .then_some(binding)
            };
            if review.has_fixed_value_guard(
                target,
                target,
                &initialize,
                &destination::trusted_literal,
            ) || destination::has_exact_membership_guard_with_stability(
                review,
                target,
                target,
                &writes,
                &|value| direct(value).is_some() || initialize(value).is_some(),
                &destination::trusted_literal,
            ) {
                return None;
            }
            let origin = destination::origin(review, target, &initialize, &direct, 24)?;
            Some(review.finding(ret, &RULE, "CWE-601", [origin, redirect]))
        })
        .collect()
}
