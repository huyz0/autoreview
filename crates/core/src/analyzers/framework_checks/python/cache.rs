use std::path::Path;

use tree_sitter::Node;

use super::bindings::{scopes, Bindings, Scope};
use super::calls::{is_async, local_module};
use super::{children, descendants, location, unparenthesized, AgentFinding, Rule};

pub(super) const ONE_SHOT_CACHE: Rule = Rule {
    id: "python-cache-one-shot-function",
    category: "correctness",
    subcategories: &["correctness.caching"],
    title: "Python cache wraps a generator or coroutine function",
    message: "This cache can return the same exhausted generator or already awaited coroutine on later calls. Cache reusable data and create a fresh iterator or coroutine for each call.",
    reference: "https://docs.python.org/3/library/functools.html#functools.lru_cache",
};

pub(super) fn inspect<'tree>(
    project: &Path,
    path: &str,
    source: &str,
    decorated: Node<'tree>,
    bindings: &Bindings<'_, 'tree>,
) -> Option<AgentFinding> {
    if path.ends_with(".pyi") {
        return None;
    }
    let function = decorated
        .child_by_field_name("definition")
        .filter(|node| node.kind() == "function_definition")?;
    // An inner decorator can turn the result into a reusable object before
    // caching. The closest decorator wraps the function itself.
    let decorator = children(decorated)
        .rev()
        .find(|node| node.kind() == "decorator")?;
    let expression = unparenthesized(children(decorator).find(|node| !node.is_extra())?);
    let callee = if expression.kind() == "call" {
        expression.child_by_field_name("function")?
    } else {
        expression
    };
    let target = bindings.resolve(callee)?;
    if !matches!(
        target.name.as_str(),
        "functools.cache" | "functools.lru_cache"
    ) || local_module(project, path, &target.name)
    {
        return None;
    }
    let body = function.child_by_field_name("body")?;
    let yield_site = descendants(body).find(|node| {
        node.kind() == "yield"
            && scopes(*node)
                .next()
                .is_some_and(|(_, scope)| scope == Scope::Function(function))
    });
    let evidence =
        yield_site.or_else(|| is_async(function).then(|| function.child(0)).flatten())?;
    let related = [Some(evidence), target.import]
        .into_iter()
        .flatten()
        .map(|node| location(path, node, source))
        .collect();
    Some(ONE_SHOT_CACHE.finding(location(path, decorator, source), related))
}
