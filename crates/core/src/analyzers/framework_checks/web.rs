pub(super) mod ambient;
mod bindings;
pub(super) mod browser_url;
pub(super) mod evaluation;
pub(super) mod express;
pub(super) mod grpc;
pub(super) mod imported_operations;
pub(super) mod node_calls;
pub(super) mod node_vm;
pub(super) mod repeated_queries;
pub(super) mod scoped_policy;
pub(super) mod string_flow;

pub(in crate::analyzers) use bindings::BindingScopes;

use std::path::Path;

use autoreview_langsupport::Language;
use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{children, descendants, text};

pub(in crate::analyzers) fn source_imports<'tree>(
    root: Node<'tree>,
    source: &str,
) -> Vec<(Node<'tree>, Node<'tree>)> {
    let calls = node_calls::NodeCalls::new(root, source);
    descendants(root)
        .filter_map(|node| {
            let path = match node.kind() {
                "import_statement" | "export_statement" => node
                    .child_by_field_name("source")
                    .or_else(|| {
                        children(node)
                            .find(|child| child.kind() == "import_require_clause")?
                            .child_by_field_name("source")
                    })?,
                "call_expression" => {
                    let callee = node.child_by_field_name("function")?;
                    if callee.kind() != "import"
                        && (text(callee, source) != "require" || !calls.unshadowed(callee))
                    {
                        return None;
                    }
                    first_argument(node)?
                }
                _ => return None,
            };
            (path.kind() == "string").then_some((node, path))
        })
        .collect()
}

pub(super) fn imports_from<'t, 's>(
    root: Node<'t>,
    source: &'s str,
    module: &'s str,
) -> impl Iterator<Item = Node<'t>> + use<'t, 's> {
    children(root).filter(move |node| {
        node.kind() == "import_statement"
            && field_text(*node, "source", source)
                .is_some_and(|name| name.trim_matches(['\'', '"']) == module)
    })
}

pub(super) fn named_imports<'t, 's>(
    root: Node<'t>,
    source: &'s str,
    module: &'s str,
) -> impl Iterator<Item = (&'s str, &'s str)> + use<'t, 's> {
    imports_from(root, source, module)
        .flat_map(descendants)
        .filter_map(move |node| {
            if node.kind() != "import_specifier" {
                return None;
            }
            let original = field_text(node, "name", source)?;
            Some((
                original,
                field_text(node, "alias", source).unwrap_or(original),
            ))
        })
}

pub(super) fn run(
    root: &Path,
    paths: &[String],
    mut check: impl FnMut(&str, &str, Node<'_>) -> Vec<AgentFinding>,
) -> Vec<AgentFinding> {
    super::run_sources(
        root,
        paths,
        |language| {
            matches!(
                language,
                Language::JavaScript | Language::TypeScript | Language::Tsx
            )
        },
        |path, source, root, _| check(path, source, root),
    )
}

pub(super) fn first_argument(call: Node<'_>) -> Option<Node<'_>> {
    children(call.child_by_field_name("arguments")?).find(|node| node.kind() != "comment")
}

pub(super) fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = children(node).filter(|node| !node.is_extra());
    let part = parts.next()?;
    parts.next().is_none().then_some(part)
}

pub(super) fn previous_statement(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.prev_named_sibling(), Node::prev_named_sibling)
        .find(|node| !node.is_extra())
}

pub(super) fn const_declaration(statement: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    lexical_declaration(statement, "const")
}

pub(super) fn lexical_declaration<'t>(
    statement: Node<'t>,
    kind: &str,
) -> Option<(Node<'t>, Node<'t>)> {
    if statement.kind() != "lexical_declaration"
        || statement.child_by_field_name("kind")?.kind() != kind
    {
        return None;
    }
    let binding = only_child(statement)?;
    let name = binding.child_by_field_name("name")?;
    (name.kind() == "identifier").then_some((name, binding.child_by_field_name("value")?))
}

pub(super) fn binding_nodes(node: Node<'_>) -> Vec<Node<'_>> {
    let binding = match node.kind() {
        "variable_declarator" | "function_declaration" | "class_declaration" => {
            node.child_by_field_name("name")
        }
        "required_parameter" | "optional_parameter" => node.child_by_field_name("pattern"),
        "catch_clause" | "arrow_function" => node.child_by_field_name("parameter"),
        "import_require_clause" => children(node).find(|part| part.kind() == "identifier"),
        "for_in_statement" if loop_binding_kind(node).is_some() => node.child_by_field_name("left"),
        "formal_parameters" => Some(node),
        _ => None,
    };
    binding.into_iter().flat_map(pattern_bindings).collect()
}

fn loop_binding_kind(node: Node<'_>) -> Option<&str> {
    let mut cursor = node.walk();
    let token = node
        .children_by_field_name("kind", &mut cursor)
        .find(|token| matches!(token.kind(), "const" | "let" | "var" | "using"))?;
    Some(token.kind())
}

pub(super) fn pattern_bindings(pattern: Node<'_>) -> Vec<Node<'_>> {
    match pattern.kind() {
        "identifier" | "shorthand_property_identifier_pattern" => vec![pattern],
        "object_pattern" | "array_pattern" | "rest_pattern" | "formal_parameters" => {
            children(pattern).flat_map(pattern_bindings).collect()
        }
        "assignment_pattern" => pattern
            .child_by_field_name("left")
            .into_iter()
            .flat_map(pattern_bindings)
            .collect(),
        "pair_pattern" => pattern
            .child_by_field_name("value")
            .into_iter()
            .flat_map(pattern_bindings)
            .collect(),
        _ => Vec::new(),
    }
}

pub(super) fn is_function(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "arrow_function" | "function_expression" | "function_declaration" | "method_definition"
    )
}

pub(super) fn reachable_literal_branch(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        if is_function(parent) {
            break;
        }
        if matches!(parent.kind(), "if_statement" | "ternary_expression") {
            if let Some(condition) = parent
                .child_by_field_name("condition")
                .and_then(node_calls::unparenthesized)
            {
                if condition.kind() == "false"
                    && parent.child_by_field_name("consequence") == Some(node)
                    || condition.kind() == "true"
                        && parent.child_by_field_name("alternative") == Some(node)
                {
                    return false;
                }
            }
        }
        node = parent;
    }
    true
}

pub(super) fn field_text<'s>(node: Node<'_>, field: &str, source: &'s str) -> Option<&'s str> {
    node.child_by_field_name(field)
        .map(|part| text(part, source))
}
