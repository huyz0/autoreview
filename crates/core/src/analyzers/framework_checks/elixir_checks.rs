use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{children, descendants, location, text, Rule};

pub(super) const REQUEST_ATOM: Rule = Rule {
    id: "elixir-request-input-to-atom-creation",
    category: "security",
    subcategories: &["runtime.resource-exhaustion"],
    title: "Elixir Plug callback creates an atom from the request path",
    message:
        "Keep the path as a string or map a finite set of supported paths to predeclared atoms.",
    reference: "https://elixir.hexdocs.pm/String.html#to_atom/1",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if root.has_error() || !source.contains("Elixir.Plug.Conn") || !source.contains("to_atom") {
        return Vec::new();
    }
    if descendants(root).any(|node| standard_module_redeclared(node, source)) {
        return Vec::new();
    }
    children(root)
        .filter(|module| bare_call(*module, "defmodule", source))
        .filter_map(|module| child(module, "do_block"))
        .flat_map(|module_body| {
            let target = children(module_body).find(|node| plug_behaviour(*node, source));
            let opaque = children(module_body).any(|node| changes_module_semantics(node, source));
            target
                .filter(|_| !opaque)
                .into_iter()
                .flat_map(move |marker| {
                    children(module_body).filter_map(move |def| {
                        let (sink, binder) = callback_sink(def, source)?;
                        Some(REQUEST_ATOM.finding(
                            location(path, sink, source),
                            vec![
                                location(path, binder, source),
                                location(path, marker, source),
                            ],
                        ))
                    })
                })
        })
        .collect()
}

fn standard_module_redeclared(node: Node<'_>, source: &str) -> bool {
    bare_call(node, "defmodule", source)
        && child(node, "arguments")
            .and_then(|args| single_child(args))
            .is_some_and(|name| {
                matches!(
                    text(name, source),
                    "String"
                        | "List"
                        | "Plug"
                        | "Plug.Conn"
                        | "Elixir.String"
                        | "Elixir.List"
                        | "Elixir.Plug"
                        | "Elixir.Plug.Conn"
                )
            })
}

fn changes_module_semantics(node: Node<'_>, source: &str) -> bool {
    if node.kind() == "unary_operator" && operator_is(node, "@", source) {
        return node
            .child_by_field_name("operand")
            .and_then(|attribute| attribute.child_by_field_name("target"))
            .is_some_and(|target| {
                matches!(
                    text(target, source),
                    "before_compile" | "on_definition" | "on_load"
                )
            });
    }
    ["use", "import", "require", "defmacro", "defmacrop"]
        .iter()
        .any(|name| bare_call(node, name, source))
}

fn plug_behaviour(node: Node<'_>, source: &str) -> bool {
    node.kind() == "unary_operator"
        && operator_is(node, "@", source)
        && node.child_by_field_name("operand").is_some_and(|attr| {
            bare_call(attr, "behaviour", source)
                && child(attr, "arguments")
                    .and_then(single_child)
                    .is_some_and(|binding| {
                        binding.kind() == "alias" && text(binding, source) == "Elixir.Plug"
                    })
        })
}

fn callback_sink<'tree>(node: Node<'tree>, source: &str) -> Option<(Node<'tree>, Node<'tree>)> {
    if !bare_call(node, "def", source) {
        return None;
    }
    let head = child(node, "arguments").and_then(single_child)?;
    if !bare_call(head, "call", source) {
        return None;
    }
    let head_args = child(head, "arguments")?;
    let mut args = children(head_args).filter(|arg| !arg.is_extra());
    let connection = args.next()?;
    let options = args.next()?;
    if options.kind() != "identifier" || args.next().is_some() {
        return None;
    }
    let binder = request_path_binding(connection, source)?;
    if text(binder, source) == text(options, source) {
        return None;
    }
    let initial = children(child(node, "do_block")?).find(|item| !item.is_extra())?;
    let sink = if initial.kind() == "binary_operator" && operator_is(initial, "=", source) {
        initial
            .child_by_field_name("left")
            .filter(|name| name.kind() == "identifier")?;
        initial.child_by_field_name("right")?
    } else {
        initial
    };
    let input = remote_argument(sink, "Elixir.String", "to_atom", source).or_else(|| {
        let chars = remote_argument(sink, "Elixir.List", "to_atom", source)?;
        remote_argument(chars, "Elixir.String", "to_charlist", source)
    })?;
    (input.kind() == "identifier" && text(input, source) == text(binder, source))
        .then_some((sink, binder))
}

fn request_path_binding<'tree>(connection: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let structure =
        if connection.kind() == "binary_operator" && operator_is(connection, "=", source) {
            let conn = connection.child_by_field_name("right")?;
            if conn.kind() != "identifier" {
                return None;
            }
            connection.child_by_field_name("left")?
        } else {
            connection
        };
    if structure.kind() != "map" {
        return None;
    }
    let name = child(structure, "struct").and_then(single_child)?;
    if name.kind() != "alias" || text(name, source) != "Elixir.Plug.Conn" {
        return None;
    }
    let keywords = child(structure, "map_content").and_then(single_child)?;
    if keywords.kind() != "keywords" {
        return None;
    }
    let entry = single_child(keywords)?;
    let key = entry.child_by_field_name("key")?;
    let binding = entry.child_by_field_name("value")?;
    (entry.kind() == "pair"
        && text(key, source).trim_end() == "request_path:"
        && binding.kind() == "identifier"
        && text(binding, source) != "_")
        .then_some(binding)
}

fn bare_call(call: Node<'_>, expected: &str, source: &str) -> bool {
    call.kind() == "call"
        && call
            .child_by_field_name("target")
            .is_some_and(|target| target.kind() == "identifier" && text(target, source) == expected)
}

fn remote_argument<'tree>(
    call: Node<'tree>,
    module: &str,
    function: &str,
    source: &str,
) -> Option<Node<'tree>> {
    if call.kind() != "call" || child(call, "do_block").is_some() {
        return None;
    }
    let target = call.child_by_field_name("target")?;
    let left = target.child_by_field_name("left")?;
    let right = target.child_by_field_name("right")?;
    if target.kind() != "dot"
        || left.kind() != "alias"
        || text(left, source) != module
        || right.kind() != "identifier"
        || text(right, source) != function
    {
        return None;
    }
    child(call, "arguments").and_then(single_child)
}

fn child<'tree>(node: Node<'tree>, kind: &str) -> Option<Node<'tree>> {
    children(node).find(|child| child.kind() == kind)
}

fn single_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut items = children(node).filter(|child| !child.is_extra());
    let item = items.next()?;
    items.next().is_none().then_some(item)
}

fn operator_is(node: Node<'_>, expected: &str, source: &str) -> bool {
    node.child_by_field_name("operator")
        .is_some_and(|operator| text(operator, source) == expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn reports_only_the_standard_atom_conversion_of_the_bound_request_path() {
        let source = r#"defmodule Audit.Path do
  @behaviour Elixir.Plug
  def init(opts), do: opts

  def call(%Elixir.Plug.Conn{request_path: path} = conn, _opts) do
    _value = Elixir.String.to_atom(path)
    conn
  end
end

defmodule Audit.Existing do
  @behaviour Elixir.Plug
  def init(opts), do: opts
  def call(%Elixir.Plug.Conn{request_path: path} = conn, _opts) do
    _value = Elixir.String.to_existing_atom(path)
    conn
  end
end
"#;
        let tree = parser_for(Language::Elixir)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let findings = inspect("fixture.ex", source, tree.root_node());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.range.start_line, 6);
        assert_eq!(
            findings[0].related_locations.as_ref().unwrap()[0]
                .range
                .start_line,
            5
        );
    }
}
