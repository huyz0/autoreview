use tree_sitter::Node;

use super::node_calls::{unparenthesized, BindingWrites, NodeCalls};
use super::string_flow::meaningful_children;

pub(in crate::analyzers::framework_checks) const MODULES: &[&str] = &["vm", "node:vm"];

#[derive(Clone, Copy)]
pub(in crate::analyzers::framework_checks) enum Method {
    RunInContext,
    RunInNewContext,
    RunInThisContext,
    CompileFunction,
    Script,
    SourceTextModule,
}

pub(in crate::analyzers::framework_checks) struct Invocation<'tree> {
    pub method: Method,
    pub arguments: Vec<Node<'tree>>,
    pub binding: Option<Node<'tree>>,
}

pub(in crate::analyzers::framework_checks) fn has_hint(source: &str) -> bool {
    [
        "runInContext",
        "runInNewContext",
        "runInThisContext",
        "compileFunction",
        "Script",
        "SourceTextModule",
    ]
    .into_iter()
    .any(|method| source.contains(method))
        && ["'vm'", "\"vm\"", "'node:vm'", "\"node:vm\""]
            .into_iter()
            .any(|module| source.contains(module))
}

pub(in crate::analyzers::framework_checks) fn invocation<'tree>(
    calls: &NodeCalls<'tree, '_>,
    site: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<Invocation<'tree>> {
    let (_, name) = calls.stable_api_method(site, MODULES, writes)?;
    if writes.namespace_member_changed(MODULES, |member| member == name) {
        return None;
    }
    let (method, arity) = match (site.kind(), name) {
        ("call_expression", "runInContext") => (Method::RunInContext, 2..=3),
        ("call_expression", "runInNewContext") => (Method::RunInNewContext, 1..=3),
        ("call_expression", "runInThisContext") => (Method::RunInThisContext, 1..=2),
        ("call_expression", "compileFunction") => (Method::CompileFunction, 1..=3),
        ("new_expression", "Script") => (Method::Script, 1..=2),
        ("new_expression", "SourceTextModule") => (Method::SourceTextModule, 1..=2),
        _ => return None,
    };
    let arguments: Vec<_> = meaningful_children(site.child_by_field_name("arguments")?).collect();
    if !arity.contains(&arguments.len())
        || arguments.iter().any(|arg| arg.kind() == "spread_element")
    {
        return None;
    }
    let callee = site
        .child_by_field_name("function")
        .or_else(|| site.child_by_field_name("constructor"))
        .and_then(unparenthesized)?;
    let reference = callee.child_by_field_name("object").unwrap_or(callee);
    let binding = calls
        .unique_reference_binding(reference)
        .or_else(|| (reference.kind() == "call_expression").then_some(reference));
    Some(Invocation {
        method,
        arguments,
        binding,
    })
}
