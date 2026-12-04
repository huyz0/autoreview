use super::super::web::node_calls::{unparenthesized, BindingWrites, NodeCalls};
use super::{descendants, discarded, location, AgentFinding, Node, Rule};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "testing-library-unobserved-async-query",
    category: "correctness",
    subcategories: &["testing.async"],
    title: "Testing Library async query or wait promise is discarded",
    message: "Await the query or wait, or return its promise from the test so rejection and completion are observed.",
    reference: "https://testing-library.com/docs/dom-testing-library/api-async/",
};

pub(super) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    libraries: &[&str],
) -> Vec<AgentFinding> {
    if libraries.is_empty()
        || !["findBy", "findAllBy", "waitFor"]
            .iter()
            .any(|op| source.contains(op))
    {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, super::TESTING_LIBRARIES);
    descendants(root)
        .filter(|call| call.kind() == "call_expression" && discarded(*call))
        .filter(|call| is_async_query(*call, &calls, &writes, libraries))
        .map(|call| RULE.finding(location(path, call, source), Vec::new()))
        .collect()
}

fn is_async_query<'t>(
    call: Node<'t>,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
    libraries: &[&str],
) -> bool {
    if calls
        .stable_api_method(call, libraries, writes)
        .is_some_and(|(_, name)| {
            matches!(name, "waitFor" | "waitForElementToBeRemoved") || finder(name)
        })
        || calls
            .stable_api_export_method(call, libraries, writes)
            .is_some_and(|(_, export, name)| export == "screen" && finder(name))
    {
        return true;
    }
    let Some((receiver, name)) = call
        .child_by_field_name("function")
        .and_then(unparenthesized)
        .and_then(|function| calls.member(function))
    else {
        return false;
    };
    if !finder(name)
        || calls
            .unique_reference_binding(receiver)
            .is_some_and(|binding| writes.member_changed(binding, |member| member == name))
    {
        return false;
    }
    let Some(origin) = unparenthesized(receiver)
        .map(|receiver| {
            calls
                .stable_initializer(receiver, writes)
                .unwrap_or(receiver)
        })
        .filter(|origin| origin.kind() == "call_expression")
    else {
        return false;
    };
    matches!(
        calls.stable_api_method(origin, libraries, writes),
        Some((_, "within"))
    )
}

fn finder(name: &str) -> bool {
    name.strip_prefix("findBy")
        .or_else(|| name.strip_prefix("findAllBy"))
        .is_some_and(|query| {
            matches!(
                query,
                "Role"
                    | "LabelText"
                    | "PlaceholderText"
                    | "Text"
                    | "DisplayValue"
                    | "AltText"
                    | "Title"
                    | "TestId"
            )
        })
}
