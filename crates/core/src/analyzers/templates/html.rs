use std::ops::Range;

use tree_sitter::Node;

pub(super) fn scripts(root: Node<'_>, source: &str) -> Vec<Range<usize>> {
    let mut queued = vec![root];
    let mut scripts = Vec::new();
    while let Some(node) = queued.pop() {
        if node.kind() == "script_element" {
            let Some(tag) = child(node, "start_tag") else {
                continue;
            };
            let executable = !has_attribute(tag, source, "src")
                && attribute(tag, source, "type")
                    .flatten()
                    .is_none_or(|value| value.trim().is_empty() || is_javascript(value));
            if executable {
                scripts.extend(child(node, "end_tag").map(|end| tag.end_byte()..end.start_byte()));
            }
        } else {
            queued.extend(children(node));
        }
    }
    scripts.sort_unstable_by_key(|range| range.start);
    scripts
}

pub(super) fn is_javascript(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "module"
            | "text/javascript"
            | "application/javascript"
            | "text/ecmascript"
            | "application/ecmascript"
            | "text/jscript"
            | "text/livescript"
            | "application/x-javascript"
            | "application/x-ecmascript"
            | "text/x-javascript"
            | "text/x-ecmascript"
            | "text/javascript1.0"
            | "text/javascript1.1"
            | "text/javascript1.2"
            | "text/javascript1.3"
            | "text/javascript1.4"
            | "text/javascript1.5"
    )
}

pub(super) fn vue_roots<'t>(root: Node<'t>, source: &str) -> Vec<Node<'t>> {
    children(root)
        .filter(|node| {
            start_tag(*node)
                .and_then(|tag| child(tag, "tag_name"))
                .is_some_and(|name| text(name, source).eq_ignore_ascii_case("template"))
        })
        .collect()
}

pub(super) fn vue_directives<'t, 's>(root: Node<'t>, source: &'s str) -> Vec<(Node<'t>, &'s str)> {
    let mut queued = vec![root];
    let mut sites = Vec::new();
    while let Some(node) = queued.pop() {
        if node.kind() == "element" {
            let Some(tag) = start_tag(node) else {
                continue;
            };
            if has_attribute(tag, source, "v-pre") {
                continue;
            }
            sites.extend(children(tag).filter_map(|attribute| {
                let name = child(attribute, "attribute_name")?;
                (text(name, source) == "v-html" && !interpolated(root, name, source))
                    .then_some(())?;
                Some((name, attribute_value(attribute, source)?))
            }));
        }
        if matches!(node.kind(), "element" | "document") {
            queued.extend(children(node));
        }
    }
    sites.sort_unstable_by_key(|(site, _)| site.start_byte());
    sites
}

fn interpolated(root: Node<'_>, name: Node<'_>, source: &str) -> bool {
    let before = &source[root.start_byte()..name.start_byte()];
    let Some(open) = before.rfind("{{") else {
        return false;
    };
    if before[open + 2..].contains("}}") || !source[name.end_byte()..root.end_byte()].contains("}}")
    {
        return false;
    }
    let offset = root.start_byte() + open;
    root.named_descendant_for_byte_range(offset, offset + 2)
        .is_some_and(|node| node.kind() == "text")
}

pub(super) fn start_tag(node: Node<'_>) -> Option<Node<'_>> {
    children(node).find(|node| matches!(node.kind(), "start_tag" | "self_closing_tag"))
}

pub(super) fn attribute<'s>(
    node: Node<'_>,
    source: &'s str,
    name: &str,
) -> Option<Option<&'s str>> {
    attribute_node(node, source, name).map(|part| attribute_value(part, source))
}

pub(super) fn attribute_node<'tree>(
    node: Node<'tree>,
    source: &str,
    name: &str,
) -> Option<Node<'tree>> {
    children(node)
        .filter(|part| part.kind() == "attribute")
        .find(|part| {
            child(*part, "attribute_name")
                .is_some_and(|key| text(key, source).eq_ignore_ascii_case(name))
        })
}

fn has_attribute(node: Node<'_>, source: &str, name: &str) -> bool {
    attribute(node, source, name).is_some()
}

pub(super) fn attribute_value<'s>(node: Node<'_>, source: &'s str) -> Option<&'s str> {
    if let Some(quoted) = child(node, "quoted_attribute_value") {
        return Some(child(quoted, "attribute_value").map_or("", |value| text(value, source)));
    }
    child(node, "attribute_value").map(|value| text(value, source))
}

pub(super) fn child<'t>(node: Node<'t>, kind: &str) -> Option<Node<'t>> {
    children(node).find(|node| node.kind() == kind)
}

pub(super) fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .collect::<Vec<_>>()
        .into_iter()
}

fn text<'s>(node: Node<'_>, source: &'s str) -> &'s str {
    node.utf8_text(source.as_bytes()).unwrap_or_default()
}
