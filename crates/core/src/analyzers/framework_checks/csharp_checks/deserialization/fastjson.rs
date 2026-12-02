use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{
    binding_type, children, descendants, identifier, local_receiver, names::Names, text,
};
use super::{argument_value, hit, no_arguments, Rule};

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
                let mut parts = children(name).filter(|node| !node.is_extra());
                let method = parts.next()?;
                let types = parts
                    .next()
                    .filter(|node| node.kind() == "type_argument_list")?;
                if children(types).filter(|node| !node.is_extra()).count() != 1 {
                    return None;
                }
                method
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
            if !is_string_value(json, source) {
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

fn is_string_value(node: Node<'_>, source: &str) -> bool {
    node.kind() == "string_literal"
        || local_receiver(node, source)
            .and_then(binding_type)
            .is_some_and(|ty| ty.kind() == "predefined_type" && text(ty, source) == "string")
}
