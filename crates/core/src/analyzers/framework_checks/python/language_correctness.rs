use std::collections::BTreeMap;

use tree_sitter::Node;

use super::arguments::call_arguments;
use super::django_fields::{class_members, stable_members};
use super::{
    children, descendants, location, text, unparenthesized, AgentFinding, PythonBindings, Rule,
};

pub(super) const CONDITIONAL_LIST_CONCAT: Rule = Rule {
    id: "python-conditional-list-concat-precedence",
    category: "maintainability",
    subcategories: &["correctness.collections"],
    title: "Conditional list expression skips concatenation on its false branch",
    message: "Group the conditional if both branches should extend the first list, or group the concatenation to make its true-branch scope explicit.",
    reference: "https://docs.python.org/3/reference/expressions.html#conditional-expressions",
};

pub(super) const INHERITED_METHOD_CONFLICT: Rule = Rule {
    id: "python-inherited-method-conflict",
    category: "maintainability",
    subcategories: &["correctness.object-lifecycle"],
    title: "Direct Python bases define competing methods",
    message: "Resolve this method explicitly in the derived class or make the base implementations cooperative.",
    reference: "https://docs.python.org/3/tutorial/classes.html#multiple-inheritance",
};

pub(super) const HASHES_UNHASHABLE_EQUALITY_CLASS: Rule = Rule {
    id: "python-hashes-unhashable-equality-class",
    category: "correctness",
    subcategories: &["correctness.collections"],
    title: "Python hashes an unhashable equality class",
    message: "Python disables hashing when this class defines equality without a hash. Use a separate hashable key or define a hash consistent with equality.",
    reference: "https://docs.python.org/3/reference/datamodel.html#object.__hash__",
};

pub(super) fn conditional_list_concat(
    file: &PythonBindings<'_, '_>,
    condition: Node<'_>,
) -> Option<AgentFinding> {
    let mut parts = children(condition).filter(|node| !node.is_extra());
    let consequent = parts.next()?;
    parts.next()?;
    let alternative = unparenthesized(parts.next()?);
    if consequent.kind() != "binary_operator"
        || consequent.child_by_field_name("operator")?.kind() != "+"
        || alternative.kind() != "list"
        || unparenthesized(consequent.child_by_field_name("left")?).kind() != "list"
        || unparenthesized(consequent.child_by_field_name("right")?).kind() != "list"
    {
        return None;
    }
    Some(CONDITIONAL_LIST_CONCAT.finding(
        location(file.path, condition, file.source),
        vec![location(file.path, alternative, file.source)],
    ))
}

pub(super) fn hash_call<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let callee = file
        .bindings
        .resolve(call.child_by_field_name("function")?)?;
    if !matches!(callee.name.as_str(), "hash" | "builtins.hash") {
        return None;
    }
    let (arguments, keywords) = call_arguments(file.source, call)?;
    let [argument] = arguments.as_slice() else {
        return None;
    };
    if !keywords.is_empty() {
        return None;
    }
    hash_operand(file, call, *argument, 0)
}

pub(super) fn hash_operand<'tree>(
    file: &PythonBindings<'_, 'tree>,
    site: Node<'tree>,
    operand: Node<'tree>,
    depth: u8,
) -> Option<AgentFinding> {
    const MAX_TUPLE_DEPTH: u8 = 8;
    let operand = unparenthesized(operand);
    if operand.kind() == "tuple" {
        if depth >= MAX_TUPLE_DEPTH {
            return None;
        }
        if children(operand).any(|node| node.kind() == "list_splat") {
            return None;
        }
        return children(operand)
            .filter(|item| !item.is_extra())
            .find_map(|item| hash_operand(file, site, item, depth + 1));
    }
    let (constructor, declarations) = file.bindings.call_origin(operand)?;
    let class = file
        .bindings
        .class_definition(constructor.child_by_field_name("function")?)?;
    if !is_root_class(file, class) {
        return None;
    }
    let members = stable_members(file, class)?;
    let equality = members.get("__eq__")?.definition;
    if equality.kind() != "function_definition" || members.contains_key("__new__") {
        return None;
    }
    let mut related = vec![location(file.path, equality, file.source)];
    if let Some(hash) = members.get("__hash__") {
        if hash.value.map(unparenthesized)?.kind() != "none" {
            return None;
        }
        related.push(location(file.path, hash.definition, file.source));
    }
    related.extend(
        declarations
            .into_iter()
            .map(|declaration| location(file.path, declaration, file.source)),
    );
    Some(HASHES_UNHASHABLE_EQUALITY_CLASS.finding(location(file.path, site, file.source), related))
}

pub(super) fn inherited_methods<'tree>(
    file: &PythonBindings<'_, 'tree>,
    class: Node<'tree>,
) -> Option<AgentFinding> {
    let bases = class.child_by_field_name("superclasses")?;
    let mut parents = children(bases).filter(|node| !node.is_extra());
    let (first, second) = (parents.next()?, parents.next()?);
    let own_members = class_members(file, class)?;
    let mut methods = BTreeMap::<&str, Vec<Node<'tree>>>::new();
    for base in [first, second].into_iter().chain(parents) {
        let base_class = file.bindings.class_definition(base)?;
        if !is_root_class(file, base_class) {
            return None;
        }
        for (name, member) in stable_members(file, base_class)? {
            if member.definition.kind() == "function_definition"
                && !name.starts_with("__")
                && !own_members.contains_key(name)
            {
                methods.entry(name).or_default().push(member.definition);
            }
        }
    }
    let conflicts: Vec<_> = methods
        .into_iter()
        .filter_map(|(name, members)| {
            (members.len() > 1
                && members.windows(2).all(|pair| pair[0] != pair[1])
                && !members
                    .iter()
                    .any(|method| calls_super_method(file, *method, name)))
            .then_some((name, members))
        })
        .collect();
    if conflicts.is_empty() {
        return None;
    }
    let mut finding = INHERITED_METHOD_CONFLICT.finding(
        location(file.path, class.child_by_field_name("name")?, file.source),
        conflicts
            .iter()
            .flat_map(|(_, members)| {
                members
                    .iter()
                    .map(|member| location(file.path, *member, file.source))
            })
            .collect(),
    );
    let names = conflicts
        .iter()
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(", ");
    finding.message = format!(
        "The direct base classes provide competing implementations of {names}. {}",
        INHERITED_METHOD_CONFLICT.message
    );
    Some(finding)
}

fn calls_super_method<'tree>(
    file: &PythonBindings<'_, 'tree>,
    method: Node<'tree>,
    name: &str,
) -> bool {
    let Some(body) = method.child_by_field_name("body") else {
        return false;
    };
    descendants(body)
        .filter(|node| node.kind() == "call")
        .any(|call| {
            let Some(attribute) = call.child_by_field_name("function") else {
                return false;
            };
            if attribute.kind() != "attribute"
                || !attribute
                    .child_by_field_name("attribute")
                    .is_some_and(|node| text(node, file.source) == name)
            {
                return false;
            }
            attribute
                .child_by_field_name("object")
                .filter(|node| node.kind() == "call")
                .and_then(|node| node.child_by_field_name("function"))
                .and_then(|node| file.bindings.resolve(node))
                .is_some_and(|target| matches!(target.name.as_str(), "super" | "builtins.super"))
        })
}

fn is_root_class<'tree>(file: &PythonBindings<'_, 'tree>, class: Node<'tree>) -> bool {
    class
        .child_by_field_name("superclasses")
        .is_none_or(|bases| {
            let mut bases = children(bases).filter(|node| !node.is_extra());
            bases.next().is_none_or(|base| {
                bases.next().is_none()
                    && file.bindings.resolve(base).is_some_and(|target| {
                        matches!(target.name.as_str(), "object" | "builtins.object")
                    })
            })
        })
}
