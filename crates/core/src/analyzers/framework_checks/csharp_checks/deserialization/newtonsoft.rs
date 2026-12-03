use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{children, descendants, identifier, member_owner, names::Names};
use super::{
    adjacent_local_value, argument_value, generic_method, hit, no_arguments, string_input, Rule,
};

const JSON: &str = "Newtonsoft.Json";
const SETTINGS: &[&str] = &["JsonSerializerSettings"];

pub(super) const RULE: Rule = Rule {
    id: "csharp-newtonsoft-type-names-without-binder",
    category: "security",
    subcategories: &["data.deserialization"],
    title: "Per-call Json.NET settings enable type-name handling without setting a binder",
    message: "Use TypeNameHandling.None for untrusted data, or provide a binder with an explicit type allowlist in these settings.",
    reference: "https://learn.microsoft.com/en-us/dotnet/fundamentals/code-analysis/quality-rules/ca2327",
};

pub(super) fn inspect(
    workspace: &Path,
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if !source.contains("TypeNameHandling")
        || !source.contains("DeserializeObject")
        || source.contains("DefaultSettings")
    {
        return Vec::new();
    }
    let mut sibling_sets_defaults = false;
    let names =
        Names::in_directory_observing(JSON, workspace, Path::new(path), root, source, |sibling| {
            sibling_sets_defaults |= sibling.contains("DefaultSettings")
        });
    if sibling_sets_defaults {
        return Vec::new();
    }
    descendants(root)
        .filter(|call| call.kind() == "invocation_expression")
        .filter_map(|read| {
            let function = read.child_by_field_name("function")?;
            if function.kind() != "member_access_expression" {
                return None;
            }
            let symbol = function.child_by_field_name("name")?;
            let method = if symbol.kind() == "generic_name" {
                generic_method(symbol)?.0
            } else {
                symbol
            };
            if identifier(method, source) != "DeserializeObject" {
                return None;
            }
            let owner = function.child_by_field_name("expression")?;
            if !names.resolves(owner, source, &["JsonConvert"], true) {
                return None;
            }
            let mut args = children(read.child_by_field_name("arguments")?)
                .filter(|arg| arg.kind() == "argument");
            let input = argument_value(args.next()?, "value", source)?;
            if !string_input(input, source) {
                return None;
            }
            let config = argument_value(args.next()?, "settings", source)?;
            if args.next().is_some() {
                return None;
            }
            let creation = if config.kind() == "identifier" {
                adjacent_local_value(config, read, source, &names, SETTINGS)?
            } else {
                config
            };
            let settings_type = names.new_type(creation, source, SETTINGS)?;
            if !no_arguments(creation) {
                return None;
            }
            let initializer = creation.child_by_field_name("initializer")?;
            let fields = super::super::identity_model::initializer_properties(initializer, source)?;
            if fields.len() != 1 {
                return None;
            }
            let &(setting, value) = fields.get("TypeNameHandling")?;
            let enum_owner = ["Auto", "Objects", "Arrays", "All"]
                .into_iter()
                .find_map(|choice| member_owner(value, choice, source))?;
            if !names.resolves(enum_owner, source, &["TypeNameHandling"], true) {
                return None;
            }
            let import = [owner, settings_type, enum_owner]
                .into_iter()
                .find_map(|reference| names.binding_import(reference, root, source));
            Some(hit(
                &RULE,
                path,
                source,
                setting,
                [symbol, settings_type].into_iter().chain(import),
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn requires_unsafe_local_settings_on_the_same_json_read() {
        let source = r#"using Newtonsoft.Json;
class Reader {
    object Direct(string value) {
        return JsonConvert.DeserializeObject<object>(value, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Auto });
    }
    object Local(string value) {
        var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
        return JsonConvert.DeserializeObject(value, settings);
    }
    object Restricted(string value) {
        return JsonConvert.DeserializeObject(value, new JsonSerializerSettings {
            TypeNameHandling = TypeNameHandling.Objects,
            SerializationBinder = new ContractsOnly(),
        });
    }
    object Defaults(string value) {
        return JsonConvert.DeserializeObject(value, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None });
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
            [4, 7],
        );
        std::fs::write(
            dir.path().join("Defaults.cs"),
            "using Newtonsoft.Json; class Defaults { void Configure() { JsonConvert.DefaultSettings = BuildSettings; } }",
        )
        .unwrap();
        assert!(inspect(dir.path(), "Reader.cs", source, tree.root_node()).is_empty());
    }
}
