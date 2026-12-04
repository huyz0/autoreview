use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{data::local_binding, descendants, location, plain_string, text};
use crate::analyzers::framework_checks::{
    java::ldap::{environment_constant, BindEnvironment},
    kotlin_syntax::statements,
};

const HASHTABLE: &str = "java.util.Hashtable";
const INITIAL_DIR_CONTEXT: &str = "javax.naming.directory.InitialDirContext";
const CONTEXT: &str = "javax.naming.Context";

pub(super) fn inspect<'source>(
    path: &str,
    source: &'source str,
    root: Node<'_>,
    resolve: &impl Fn(&'source str) -> Option<&'source str>,
) -> Vec<AgentFinding> {
    descendants(root)
        .filter(|node| node.kind() == "call_expression" && !node.has_error())
        .filter_map(|site| {
            let (target, arguments) = call_parts(site)?;
            let [environment] = arguments.as_slice() else {
                return None;
            };
            if resolve(text(target, source)) != Some(INITIAL_DIR_CONTEXT)
                || environment.kind() != "identifier"
            {
                return None;
            }
            let owner = text(*environment, source).trim_matches('`');
            let statement = statement(site)?;
            if descendants(statement)
                .any(|node| node != *environment && identifier_is(node, owner, source))
            {
                return None;
            }
            let updates = reaching_configuration(statement, owner, source, resolve)?;
            let mut configuration = BindEnvironment::default();
            for (key, value, update) in updates.into_iter().rev() {
                configuration.record(key, value, update);
            }
            let (rule, related, snippet) = configuration.issue()?;
            let mut anchor = location(path, site, source);
            anchor.snippet = "LDAP directory context with a configured principal".into();
            let mut evidence = location(path, related, source);
            evidence.snippet = snippet.into();
            Some(rule.finding(anchor, vec![evidence]))
        })
        .collect()
}

fn statement(site: Node<'_>) -> Option<Node<'_>> {
    let parent = site.parent()?;
    if parent.kind() == "block" {
        return Some(site);
    }
    if parent.parent()?.kind() != "block" {
        return None;
    }
    if parent.kind() == "return_expression" {
        return (only_child(parent)? == site).then_some(parent);
    }
    local_binding(parent)
        .filter(|(_, _, initializer)| *initializer == site)
        .map(|_| parent)
}

type Entry<'tree, 'source> = (&'source str, Option<&'source str>, Node<'tree>);

fn reaching_configuration<'tree, 'source>(
    statement: Node<'tree>,
    owner: &str,
    source: &'source str,
    resolve: &impl Fn(&'source str) -> Option<&'source str>,
) -> Option<Vec<Entry<'tree, 'source>>> {
    let mut updates = Vec::new();
    let previous = std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling);
    for prior in previous.filter(|node| !node.is_extra()) {
        if !descendants(prior).any(|node| identifier_is(node, owner, source)) {
            continue;
        }
        if let Some((name, ty, initializer)) = local_binding(prior) {
            if !identifier_is(name, owner, source) {
                return None;
            }
            let (factory, arguments) = call_parts(initializer)?;
            if resolve(text(factory, source)) != Some(HASHTABLE)
                || !arguments.is_empty()
                || ty.is_some_and(|ty| {
                    let spelling = text(ty, source);
                    resolve(spelling.split('<').next().unwrap_or(spelling).trim())
                        != Some(HASHTABLE)
                })
            {
                return None;
            }
            return Some(updates);
        }
        let (receiver, key, value) = entry_write(prior, source)?;
        if !identifier_is(receiver, owner, source)
            || descendants(key)
                .chain(descendants(value))
                .any(|node| identifier_is(node, owner, source))
        {
            return None;
        }
        updates.push((
            environment_key(key, source, resolve)?,
            plain_string(value, source),
            prior,
        ));
    }
    None
}

fn entry_write<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, Node<'tree>, Node<'tree>)> {
    if node.kind() == "assignment" && node.child_by_field_name("operator")?.kind() == "=" {
        let target = node.child_by_field_name("left")?;
        if target.kind() != "index_expression" {
            return None;
        }
        let mut slots = statements(target);
        let receiver = slots.next()?;
        let key = slots.next()?;
        if slots.next().is_some() {
            return None;
        }
        return Some((receiver, key, node.child_by_field_name("right")?));
    }
    let (member, values) = call_parts(node)?;
    let (receiver, method) = member_parts(member)?;
    let [key, value] = values.as_slice() else {
        return None;
    };
    (text(method, source) == "put").then_some((receiver, *key, *value))
}

fn environment_key<'source>(
    node: Node<'_>,
    source: &'source str,
    resolve: &impl Fn(&'source str) -> Option<&'source str>,
) -> Option<&'source str> {
    if let Some(literal) = plain_string(node, source) {
        return Some(literal);
    }
    let (constant, field) = member_parts(node)?;
    if resolve(text(constant, source)) != Some(CONTEXT) {
        return None;
    }
    environment_constant(text(field, source))
}

fn member_parts(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if node.kind() != "navigation_expression" || node.child(1)?.kind() != "." {
        return None;
    }
    let mut parts = statements(node);
    let receiver = parts.next()?;
    let member = parts.next()?;
    (parts.next().is_none() && member.kind() == "identifier").then_some((receiver, member))
}

fn call_parts(node: Node<'_>) -> Option<(Node<'_>, Vec<Node<'_>>)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let mut parts = statements(node);
    let target = parts.next()?;
    let mut args = parts.next()?;
    if args.kind() == "type_arguments" {
        args = parts.next()?;
    }
    if parts.next().is_some() || args.kind() != "value_arguments" {
        return None;
    }
    let values = statements(args)
        .map(|argument| {
            (argument.kind() == "value_argument")
                .then(|| only_child(argument))
                .flatten()
        })
        .collect::<Option<Vec<_>>>()?;
    Some((target, values))
}

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = statements(node);
    let child = parts.next()?;
    parts.next().is_none().then_some(child)
}

fn identifier_is(node: Node<'_>, name: &str, source: &str) -> bool {
    node.kind() == "identifier" && text(node, source).trim_matches('`') == name
}
