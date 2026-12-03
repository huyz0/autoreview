use std::collections::{BTreeMap, BTreeSet};

use tree_sitter::Node;

use super::syntax::{Format, Source};

pub(super) type Address = (String, String);

#[derive(Default)]
pub(super) struct Graph {
    dependencies: BTreeMap<Address, Option<BTreeSet<Address>>>,
}

impl Graph {
    pub(super) fn observe(&mut self, address: Address, source: &Source<'_>, body: Node<'_>) {
        self.dependencies
            .entry(address)
            .and_modify(|edges| *edges = None)
            .or_insert_with(|| resource_edges(source, body));
    }

    // None means that a reachable resource has unresolved dependency expressions.
    pub(super) fn reaches(&self, start: &Address, target: &Address) -> Option<bool> {
        let mut pending = vec![start];
        let mut seen = BTreeSet::new();
        let mut complete = true;
        while let Some(address) = pending.pop() {
            if address == target {
                return Some(true);
            }
            if !seen.insert(address) {
                continue;
            }
            if let Some(dependencies) = self.dependencies.get(address).and_then(Option::as_ref) {
                pending.extend(dependencies);
            } else {
                complete = false;
            }
        }
        complete.then_some(false)
    }
}

fn resource_edges(source: &Source<'_>, body: Node<'_>) -> Option<BTreeSet<Address>> {
    let mut edges = BTreeSet::new();
    block_edges(source, body, &mut edges, 0)?;
    Some(edges)
}

fn block_edges(
    source: &Source<'_>,
    body: Node<'_>,
    edges: &mut BTreeSet<Address>,
    depth: usize,
) -> Option<()> {
    if depth >= 64 {
        return None;
    }
    let mut fields = BTreeSet::new();
    for field in source.fields(body) {
        let key = source.key_name(field.key)?;
        if !fields.insert(key.clone()) {
            return None;
        }
        match (depth, key.as_str()) {
            (0, "provider") => {}
            (0, "depends_on") => {
                for dependency in source.sequence(field.value)? {
                    // The JSON mapping gives depends_on a special literal-address syntax.
                    let address = match source.format {
                        Format::Hcl => source.reference_text(dependency),
                        Format::Json => source.string(dependency),
                    }?;
                    traversal_edges(&address, edges)?;
                }
            }
            _ => expression_edges(source, field.value, edges, depth)?,
        }
    }
    for nested in source.nested_hcl_bodies(body) {
        block_edges(source, nested, edges, depth + 1)?;
    }
    Some(())
}

fn expression_edges(
    source: &Source<'_>,
    node: Node<'_>,
    edges: &mut BTreeSet<Address>,
    depth: usize,
) -> Option<()> {
    if depth >= 64 {
        return None;
    }
    if source.is_null(node) || source.boolean(node).is_some() || source.is_numeric_literal(node) {
        return Some(());
    }
    if let Some(template) = source.template_text(node) {
        if template.contains("%{") {
            return None;
        }
        let mut pending = template.as_str();
        while let Some((prefix, expression)) = pending.split_once(concat!("$", "{")) {
            if prefix.ends_with('$') {
                return None;
            }
            let (expression, remainder) = expression.split_once('}')?;
            traversal_edges(expression, edges)?;
            pending = remainder;
        }
        return Some(());
    }
    if let Some(elements) = source
        .sequence(node)
        .or_else(|| source.call_arguments(node))
    {
        for element in elements {
            expression_edges(source, element, edges, depth + 1)?;
        }
        return Some(());
    }
    if source.is_object(node) {
        let mut keys = BTreeSet::new();
        for field in source.map_fields(node) {
            if !keys.insert(source.key_name(field.key)?) {
                return None;
            }
            expression_edges(source, field.value, edges, depth + 1)?;
        }
        return Some(());
    }
    traversal_edges(&source.reference_text(node)?, edges)
}

fn traversal_edges(reference: &str, edges: &mut BTreeSet<Address>) -> Option<()> {
    let mut parts = reference.trim().split('.').map(str::trim);
    let (kind, name) = (parts.next()?, parts.next()?);
    if !identifier(kind) || !identifier(name) || !parts.all(identifier) {
        return None;
    }
    match kind {
        "var" | "path" | "terraform" => {}
        "local" | "module" | "data" | "each" | "count" | "self" | "ephemeral" => return None,
        _ => {
            edges.insert((kind.to_owned(), name.to_owned()));
        }
    }
    Some(())
}

pub(super) fn identifier(value: &str) -> bool {
    let mut chars = value.chars();
    chars
        .next()
        .is_some_and(|ch| ch.is_alphabetic() || ch == '_')
        && chars.all(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '-'))
}
