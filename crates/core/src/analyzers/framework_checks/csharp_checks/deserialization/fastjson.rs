use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{children, descendants, identifier, names::Names, text};
use super::{argument_value, generic_method, hit, no_arguments, string_input, Rule};

const NAMESPACE: &str = "fastJSON";

pub(super) const RULE: Rule = Rule {
    id: "csharp-fastjson-disabled-type-checking",
    category: "security",
    subcategories: &["data.deserialization"],
    title: "fastJSON deserializes with list type checking disabled",
    message:
        "Keep list type checking enabled or use a serializer that reads only explicit data types.",
    reference: "https://github.com/mgholam/fastJSON",
};

pub(super) fn inspect(
    workspace: &Path,
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if !source.contains("ToObject") || !source.contains("BadListTypeChecking") {
        return Vec::new();
    }
    let names = Names::in_directory(NAMESPACE, workspace, Path::new(path), root, source);
    descendants(root)
        .filter(|call| call.kind() == "invocation_expression")
        .filter_map(|call| {
            let callee = call.child_by_field_name("function")?;
            if callee.kind() != "member_access_expression" {
                return None;
            }
            let name = callee.child_by_field_name("name")?;
            let method = if name.kind() == "generic_name" {
                generic_method(name)?.0
            } else {
                name
            };
            let owner = callee.child_by_field_name("expression")?;
            if identifier(method, source) != "ToObject"
                || !names.resolves(owner, source, &["JSON"], true)
            {
                return None;
            }
            let list = call.child_by_field_name("arguments")?;
            let mut args = children(list).filter(|arg| arg.kind() == "argument");
            let json = argument_value(args.next()?, "json", source)?;
            if !string_input(json, source) {
                return None;
            }
            let options = argument_value(args.next()?, "param", source)?;
            if args.next().is_some() || !no_arguments(options) {
                return None;
            }
            let options_type = names.new_type(options, source, &["JSONParameters"])?;
            let init = options.child_by_field_name("initializer")?;
            let properties = super::super::identity_model::initializer_properties(init, source)?;
            let &(setting, value) = properties.get("BadListTypeChecking")?;
            if value.kind() != "boolean_literal" || text(value, source) != "false" {
                return None;
            }
            Some(hit(
                &RULE,
                path,
                source,
                setting,
                [owner, options_type, method].into_iter().chain(
                    names
                        .binding_import(owner, root, source)
                        .or_else(|| names.binding_import(options_type, root, source)),
                ),
            ))
        })
        .collect()
}
