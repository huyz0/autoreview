use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{
    binding_initializer, binding_type, children, descendants, identifier, is_trivia, local_receiver,
    member_owner, names::Names, sole_child, text,
};
use super::{
    argument_value, assignment_parts, direct_statement, generic_method, hit, sole_child_declarator,
    Rule,
};

const JSON: &str = "MBrace.FsPickler.Json";

pub(super) const RULE: Rule = Rule {
    id: "csharp-fspickler-unrestricted-object-read",
    category: "security",
    subcategories: &["data.deserialization"],
    title: "FsPickler reads an object with payload-driven type resolution enabled",
    message: "Disable subtype resolution for data with fixed types or use a serializer that reads only expected data types.",
    reference: "https://mbraceproject.github.io/FsPickler/reference/mbrace-fspickler-fspicklerserializer.html",
};

pub(super) fn inspect(
    workspace: &Path,
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if !source.contains("CreateJsonSerializer")
        || !(source.contains("Deserialize") || source.contains("UnPickleOfString"))
    {
        return Vec::new();
    }
    let context =
        |namespace| Names::in_directory(namespace, workspace, Path::new(path), root, source);
    let names = context(JSON);
    let io = source.contains("Deserialize").then(|| context("System.IO"));
    descendants(root)
        .filter(|call| call.kind() == "invocation_expression")
        .filter_map(|read| {
            let function = read.child_by_field_name("function")?;
            if function.kind() != "member_access_expression" {
                return None;
            }
            let generic = function.child_by_field_name("name")?;
            let (method, ty) = generic_method(generic)?;
            if text(ty, source) != "object" {
                return None;
            }
            let name = identifier(method, source);
            let parameter = match name {
                "Deserialize" => "stream",
                "UnPickleOfString" => "pickle",
                _ => return None,
            };
            let input = argument_value(
                sole_child(read.child_by_field_name("arguments")?)?,
                parameter,
                source,
            )?;
            if !typed_input(input, name, source, io.as_ref()) {
                return None;
            }
            let receiver = function.child_by_field_name("expression")?;
            let (factory, setting) = if receiver.kind() == "invocation_expression" {
                (receiver, None)
            } else {
                local_factory(receiver, read, source, &names)?
            };
            let owner = member_owner(
                factory.child_by_field_name("function")?,
                "CreateJsonSerializer",
                source,
            )?;
            if factory.kind() != "invocation_expression"
                || !names.resolves(owner, source, &["FsPickler"], true)
                || children(factory.child_by_field_name("arguments")?)
                    .any(|arg| arg.kind() == "argument")
            {
                return None;
            }
            Some(hit(
                &RULE,
                path,
                source,
                generic,
                [
                    Some(factory),
                    setting,
                    names.binding_import(owner, root, source),
                ]
                .into_iter()
                .flatten(),
            ))
        })
        .collect()
}

fn typed_input(input: Node<'_>, method: &str, source: &str, io: Option<&Names>) -> bool {
    if method == "UnPickleOfString" && input.kind() == "string_literal" {
        return true;
    }
    let Some(ty) = local_receiver(input, source).and_then(binding_type) else {
        return false;
    };
    if method == "UnPickleOfString" {
        return ty.kind() == "predefined_type" && text(ty, source) == "string";
    }
    io.is_some_and(|names| names.resolves(ty, source, &["Stream", "MemoryStream"], false))
}

fn local_factory<'tree>(
    receiver: Node<'tree>,
    read: Node<'tree>,
    source: &str,
    names: &Names,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    let binding = local_receiver(receiver, source)?;
    let ty = binding_type(binding)?;
    if ty.kind() != "implicit_type" && !names.resolves(ty, source, &["JsonSerializer"], false) {
        return None;
    }
    let declaration = binding.parent()?;
    if sole_child_declarator(declaration)? != binding {
        return None;
    }
    let statement = direct_statement(read)?;
    let constructed = declaration.parent()?;
    if constructed.kind() != "local_declaration_statement"
        || constructed.parent()? != statement.parent()?
    {
        return None;
    }
    let factory = binding_initializer(binding)?;
    let previous = previous_statement(statement)?;
    if constructed == previous {
        return Some((factory, None));
    }
    if previous.kind() != "expression_statement" || constructed != previous_statement(previous)? {
        return None;
    }
    let write = sole_child(previous)?;
    let (left, value) = assignment_parts(write)?;
    if value.kind() != "boolean_literal" {
        return None;
    }
    let name = left.child_by_field_name("name")?;
    let name = identifier(name, source);
    if name != "DisableAssemblyLoading"
        && !(name == "DisableSubtypeResolution" && text(value, source) == "false")
    {
        return None;
    }
    let updated = member_owner(left, name, source)?;
    (updated.kind() == "identifier" && local_receiver(updated, source)? == binding)
        .then_some((factory, Some(write)))
}

fn previous_statement(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.prev_named_sibling(), Node::prev_named_sibling)
        .find(|part| !is_trivia(part))
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn requires_a_bound_object_read_with_subtype_resolution_enabled() {
        let source = r#"using MBrace.FsPickler.Json;
class Reader {
    object FromStream(global::System.IO.Stream source) {
        var serializer = FsPickler.CreateJsonSerializer();
        return serializer.Deserialize<object>(source);
    }
    object FromText(string source) {
        var serializer = FsPickler.CreateJsonSerializer();
        serializer.DisableAssemblyLoading = true;
        return serializer.UnPickleOfString<object>(source);
    }
    object Hardened(string source) {
        var serializer = FsPickler.CreateJsonSerializer();
        serializer.DisableSubtypeResolution = true;
        return serializer.UnPickleOfString<object>(source);
    }
}
"#;
        let dir = tempfile::tempdir().unwrap();
        let tree = parser_for(Language::CSharp)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let hits = inspect(dir.path(), "Reader.cs", source, tree.root_node());
        assert_eq!(
            hits.iter()
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            [5, 10],
        );
    }
}
