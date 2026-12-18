use std::collections::HashMap;

use tree_sitter::Node;

use super::{
    arguments::static_value, children, descendants, location, text, unparenthesized, AgentFinding,
    PythonBindings, Rule,
};

pub(super) const LIST_MUTATION: Rule = Rule {
    id: "python-list-mutation-during-iteration",
    category: "correctness",
    subcategories: &["collection.iteration"],
    title: "List changes while its live iterator is in use",
    message: "Iterate over a snapshot or collect the changes and apply them after the loop.",
    reference: "https://docs.python.org/3/tutorial/controlflow.html#for-statements",
};
pub(super) const DICT_DELETION: Rule = Rule {
    id: "python-dict-deletion-during-iteration",
    title: "Dictionary entries are deleted while its live iterator is in use",
    message: "Iterate over a snapshot of the keys or defer deletion until after the loop. Changing the dictionary size can interrupt iteration.",
    reference: "https://docs.python.org/3/library/stdtypes.html#dictionary-view-objects",
    ..LIST_MUTATION
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Collection {
    List,
    Dict,
}

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    loop_node: Node<'tree>,
) -> Option<AgentFinding> {
    let iterable = unparenthesized(loop_node.child_by_field_name("right")?);
    let (reference, dict_view) = if iterable.kind() == "call" {
        let method = iterable.child_by_field_name("function")?;
        if !matches!(member(file, method)?, "keys" | "items" | "values")
            || children(iterable.child_by_field_name("arguments")?)
                .any(|argument| !argument.is_extra())
        {
            return None;
        }
        (method.child_by_field_name("object")?, true)
    } else {
        (iterable, false)
    };
    let body = loop_node.child_by_field_name("body")?;
    let left = loop_node.child_by_field_name("left")?;
    let Some(name) = identifier(file, reference) else {
        // `for k in self.cache.keys(): del self.cache[k]`: a dict view proves the
        // kind, and an attribute path that the loop never reassigns names one
        // dictionary throughout.
        let path = attribute_path(file, reference)?;
        if !dict_view || assigns_path(body, path, file.source) {
            return None;
        }
        return report(file, loop_node, body, Collection::Dict, None, |receiver| {
            attribute_path(file, receiver) == Some(path)
        });
    };
    if binds(left, name, file.source) || rebinds(body, name, file.source) {
        return None;
    }
    let Some((origin, evidence)) = collection_origin(file, reference, loop_node) else {
        // Iterating keys(), items() or values() proves a dictionary even when
        // its origin is a parameter or a lookup this file cannot follow.
        if !dict_view {
            return None;
        }
        return report(file, loop_node, body, Collection::Dict, None, |receiver| {
            identifier(file, receiver) == Some(name)
        });
    };
    let kind = collection_kind(file, origin)?;
    if dict_view && kind != Collection::Dict {
        return None;
    }

    let mut aliases = HashMap::new();
    let locations: Vec<_> = descendants(body)
        .filter(|site| matches!(site.kind(), "call" | "delete_statement"))
        .filter(|site| executes_in(*site, loop_node))
        .filter(|site| {
            mutation_receivers(file, *site, kind).any(|receiver| {
                let Some(receiver_name) = identifier(file, receiver) else {
                    return false;
                };
                receiver_name == name
                    || *aliases.entry(receiver_name).or_insert_with(|| {
                        !binds(left, receiver_name, file.source)
                            && !rebinds(body, receiver_name, file.source)
                            && collection_origin(file, receiver, loop_node)
                                .is_some_and(|(value, _)| value == origin)
                    })
            })
        })
        .filter(|site| !exits_iteration(*site, loop_node))
        .map(|site| location(file.path, site, file.source))
        .collect();
    if locations.is_empty() {
        return None;
    }
    let rule = match kind {
        Collection::List => &LIST_MUTATION,
        Collection::Dict => &DICT_DELETION,
    };
    let mut related = locations;
    related.extend(evidence.map(|binding| location(file.path, binding, file.source)));
    Some(rule.finding(location(file.path, loop_node, file.source), related))
}

fn report<'tree>(
    file: &PythonBindings<'_, 'tree>,
    loop_node: Node<'tree>,
    body: Node<'tree>,
    kind: Collection,
    evidence: Option<Node<'tree>>,
    same_collection: impl Fn(Node<'tree>) -> bool,
) -> Option<AgentFinding> {
    let mut related: Vec<_> = descendants(body)
        .filter(|site| matches!(site.kind(), "call" | "delete_statement"))
        .filter(|site| executes_in(*site, loop_node))
        .filter(|site| mutation_receivers(file, *site, kind).any(&same_collection))
        .filter(|site| !exits_iteration(*site, loop_node))
        .map(|site| location(file.path, site, file.source))
        .collect();
    if related.is_empty() {
        return None;
    }
    let rule = match kind {
        Collection::List => &LIST_MUTATION,
        Collection::Dict => &DICT_DELETION,
    };
    related.extend(evidence.map(|binding| location(file.path, binding, file.source)));
    Some(rule.finding(location(file.path, loop_node, file.source), related))
}

/// `a.b.c` built only from identifiers and attributes, as written.
fn attribute_path<'source>(
    file: &PythonBindings<'source, '_>,
    node: Node<'_>,
) -> Option<&'source str> {
    let mut part = node;
    while part.kind() == "attribute" {
        part = part.child_by_field_name("object")?;
    }
    (node.kind() == "attribute" && part.kind() == "identifier").then(|| text(node, file.source))
}

fn assigns_path(node: Node<'_>, path: &str, source: &str) -> bool {
    std::iter::once(node).chain(descendants(node)).any(|part| {
        matches!(
            part.kind(),
            "assignment" | "augmented_assignment" | "for_statement"
        ) && part.child_by_field_name("left").is_some_and(|target| {
            std::iter::once(target)
                .chain(descendants(target))
                .any(|piece| piece.kind() == "attribute" && text(piece, source) == path)
        })
    })
}

fn collection_origin<'tree>(
    file: &PythonBindings<'_, 'tree>,
    reference: Node<'tree>,
    loop_node: Node<'tree>,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    let (value, evidence) = static_value(&file.bindings, reference);
    if value != reference && collection_kind(file, value).is_some() {
        return Some((value, evidence.into_iter().next()));
    }
    let name = identifier(file, reference)?;
    if file.bindings.redirected(reference) {
        return None;
    }
    // Repeated initializations remain distinguishable when the latest write is
    // a direct assignment in this suite and no intervening statement can rebind it.
    let previous = std::iter::successors(loop_node.prev_named_sibling(), Node::prev_named_sibling)
        .find(|statement| rebinds(*statement, name, file.source))?;
    let statement = (previous.kind() == "expression_statement")
        .then(|| children(previous).find(|child| !child.is_extra()))??;
    if statement.kind() != "assignment"
        || identifier(file, statement.child_by_field_name("left")?) != Some(name)
    {
        return None;
    }
    let initializer = statement.child_by_field_name("right")?;
    let (value, _) = static_value(&file.bindings, initializer);
    collection_kind(file, value).map(|_| (value, Some(previous)))
}

fn collection_kind<'tree>(
    file: &PythonBindings<'_, 'tree>,
    node: Node<'tree>,
) -> Option<Collection> {
    match node.kind() {
        "list" | "list_comprehension" => Some(Collection::List),
        "dictionary" | "dictionary_comprehension" => Some(Collection::Dict),
        "call" => match file
            .resolve(node.child_by_field_name("function")?)?
            .as_str()
        {
            "list" | "builtins.list" => Some(Collection::List),
            "dict" | "builtins.dict" => Some(Collection::Dict),
            _ => None,
        },
        _ => None,
    }
}

fn mutation_receivers<'tree>(
    file: &PythonBindings<'_, 'tree>,
    site: Node<'tree>,
    kind: Collection,
) -> impl Iterator<Item = Node<'tree>> {
    let reaches = |method| {
        let named = member(file, method)?;
        let args: Vec<_> = children(site.child_by_field_name("arguments")?)
            .filter(|arg| !arg.is_extra())
            .collect();
        let count = args.len();
        if args.iter().any(|arg| {
            matches!(
                arg.kind(),
                "list_splat" | "dictionary_splat" | "keyword_argument"
            )
        }) {
            return None;
        }
        let supported = matches!(
            (kind, named, count),
            (Collection::List, "append" | "extend" | "remove", 1)
                | (Collection::List, "insert", 2)
                | (Collection::List, "pop", 0 | 1)
                | (Collection::List | Collection::Dict, "clear", 0)
                | (Collection::Dict, "pop", 1 | 2)
                | (Collection::Dict, "popitem", 0)
        );
        supported.then(|| method.child_by_field_name("object"))?
    };
    let method = site.child_by_field_name("function").and_then(reaches);
    let deletions = (site.kind() == "delete_statement")
        .then_some(site)
        .into_iter()
        .flat_map(children)
        .flat_map(|part| {
            if part.kind() == "expression_list" {
                children(part).collect()
            } else {
                vec![part]
            }
        })
        .filter(|part| part.kind() == "subscript")
        .filter_map(|part| part.child_by_field_name("value"));
    method.into_iter().chain(deletions)
}

fn identifier<'source>(file: &PythonBindings<'source, '_>, node: Node<'_>) -> Option<&'source str> {
    (node.kind() == "identifier").then(|| text(node, file.source))
}

fn member<'source>(file: &PythonBindings<'source, '_>, node: Node<'_>) -> Option<&'source str> {
    node.child_by_field_name("attribute")
        .map(|attribute| text(attribute, file.source))
}

fn rebinds(node: Node<'_>, name: &str, source: &str) -> bool {
    std::iter::once(node).chain(descendants(node)).any(|part| {
        let field = match part.kind() {
            "assignment" | "augmented_assignment" | "for_statement" => "left",
            "named_expression" | "function_definition" | "class_definition" => "name",
            "as_pattern" | "except_clause" => "alias",
            "case_pattern" | "type_alias_statement" => {
                let pattern = part.child_by_field_name("left").unwrap_or(part);
                return descendants(pattern)
                    .any(|target| target.kind() == "identifier" && text(target, source) == name);
            }
            "delete_statement" => return children(part).any(|target| binds(target, name, source)),
            "import_statement"
            | "import_from_statement"
            | "global_statement"
            | "nonlocal_statement" => {
                return descendants(part)
                    .any(|target| target.kind() == "identifier" && text(target, source) == name)
            }
            _ => return false,
        };
        part.child_by_field_name(field)
            .is_some_and(|target| binds(target, name, source))
    })
}

fn binds(node: Node<'_>, name: &str, source: &str) -> bool {
    match node.kind() {
        "identifier" => text(node, source) == name,
        "pattern_list" | "tuple_pattern" | "list_pattern" | "list_splat_pattern" | "tuple"
        | "list" | "expression_list" => children(node).any(|target| binds(target, name, source)),
        _ => false,
    }
}

fn executes_in(site: Node<'_>, enclosing: Node<'_>) -> bool {
    let mut part = site;
    while let Some(parent) = part.parent() {
        if parent == enclosing {
            return true;
        }
        if matches!(
            parent.kind(),
            "function_definition"
                | "class_definition"
                | "lambda"
                | "list_comprehension"
                | "dictionary_comprehension"
                | "set_comprehension"
                | "generator_expression"
        ) {
            return false;
        }
        if parent.kind() == "if_statement"
            && parent
                .child_by_field_name("condition")
                .is_some_and(|condition| unparenthesized(condition).kind() == "false")
            && parent.child_by_field_name("consequence") == Some(part)
        {
            return false;
        }
        part = parent;
    }
    false
}

fn exits_iteration(site: Node<'_>, enclosing: Node<'_>) -> bool {
    for part in
        std::iter::successors(Some(site), Node::parent).take_while(|node| *node != enclosing)
    {
        if !part.parent().is_some_and(|parent| parent.kind() == "block") {
            continue;
        }
        let next = std::iter::successors(part.next_named_sibling(), Node::next_named_sibling)
            .find(|node| !node.is_extra());
        if next.is_some_and(|node| {
            let ancestors = std::iter::successors(node.parent(), Node::parent)
                .take_while(|parent| *parent != enclosing);
            let tries = ancestors
                .clone()
                .filter(|parent| parent.kind() == "try_statement");
            match node.kind() {
                "return_statement" => tries.count() == 0,
                "break_statement" => {
                    !ancestors
                        .clone()
                        .any(|parent| matches!(parent.kind(), "for_statement" | "while_statement"))
                        && !tries.into_iter().any(|parent| {
                            children(parent).any(|part| part.kind() == "finally_clause")
                        })
                }
                _ => false,
            }
        }) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collections_require_a_live_binding_and_a_reachable_next_iteration() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"def check(others):
    items = [1, 2]
    for item in items:
        [items.pop() for items in others]
        generator = (items.pop() for _ in others)
    for item in items:
        items.pop()
        break
    for item in items:
        try:
            items.pop()
            break
        finally:
            continue

def check_dict():
    data = {"a": 1, "b": 2}
    alias = data
    for key in data.keys():
        del alias[key]
"#;
        std::fs::write(directory.path().join("check.py"), source).unwrap();
        let findings = super::super::run(directory.path(), &["check.py".into()]);
        let hits: Vec<_> = findings
            .iter()
            .filter_map(|finding| {
                let id = finding.source.rule_id.as_deref()?;
                [LIST_MUTATION.id, DICT_DELETION.id]
                    .contains(&id)
                    .then_some((id, finding.location.range.start_line))
            })
            .collect();
        assert_eq!(hits, [(LIST_MUTATION.id, 9), (DICT_DELETION.id, 19)]);
    }

    #[test]
    fn dict_views_prove_a_dictionary_without_a_visible_origin() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"def prune(top, order, deferred):
    for key in top.raw.keys():
        if key not in order:
            del top.raw[key]
    for label, action in deferred.items():
        deferred.pop(label)
    for key in list(top.raw.keys()):
        del top.raw[key]
    for key in top.raw.keys():
        top.raw = {}
        del top.raw[key]
    for item in deferred:
        deferred.pop(item)
    for key in deferred.keys():
        del deferred[key]
        break
"#;
        std::fs::write(directory.path().join("prune.py"), source).unwrap();
        let findings = super::super::run(directory.path(), &["prune.py".into()]);
        let hits: Vec<_> = findings
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(DICT_DELETION.id))
            .map(|finding| finding.location.range.start_line)
            .collect();
        assert_eq!(hits, [2, 5]);
    }
}
