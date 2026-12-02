use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    binding_initializer, binding_type, children, descendants, expression_field, identifier,
    local_receiver, location, member_owner, names::Names, sole_child, strip_parens, text, Rule,
};

mod fastjson;
mod fspickler;
mod newtonsoft;

const WEB: &str = "System.Web.Script.Serialization";
const SOAP: &str = "System.Runtime.Serialization.Formatters.Soap";
const REMOTING: &str = "System.Runtime.Remoting.Channels";
const FORMATTERS: &str = "System.Runtime.Serialization.Formatters";
const RESOLVER_TYPES: &[&str] = &["SimpleTypeResolver", "JavaScriptTypeResolver"];
const PROVIDER: &[&str] = &["BinaryServerFormatterSinkProvider"];

const SOAP_FORMATTER: Rule = Rule {
    id: "csharp-soap-formatter-construction",
    category: "security",
    subcategories: &["data.deserialization"],
    title: "Code constructs a legacy SoapFormatter",
    message: "Migrate to a serializer that processes an explicit set of data types, such as DataContractSerializer when XML compatibility is required.",
    reference: "https://learn.microsoft.com/en-us/dotnet/standard/serialization/binaryformatter-security-guide",
};

const SIMPLE_TYPE_RESOLVER: Rule = Rule {
    id: "csharp-javascript-serializer-simple-type-resolver",
    title: "JavaScriptSerializer uses the unrestricted SimpleTypeResolver",
    message: "Use a serializer with explicit data types, or restrict type resolution to an allowlist if the legacy format must be retained.",
    reference: "https://learn.microsoft.com/en-us/dotnet/fundamentals/code-analysis/quality-rules/ca2321",
    ..SOAP_FORMATTER
};

const FULL_TYPE_FILTER: Rule = Rule {
    id: "csharp-remoting-full-type-filter",
    title: "Binary remoting provider enables the Full deserialization filter",
    message: "Migrate the endpoint away from .NET Remoting and use a format that permits only expected data types.",
    reference: "https://learn.microsoft.com/en-us/dotnet/api/system.runtime.remoting.channels.binaryserverformattersinkprovider.typefilterlevel",
    ..SOAP_FORMATTER
};

pub(in crate::analyzers::framework_checks) const RULES: [&Rule; 6] = [
    &SOAP_FORMATTER,
    &SIMPLE_TYPE_RESOLVER,
    &FULL_TYPE_FILTER,
    &fastjson::RULE,
    &fspickler::RULE,
    &newtonsoft::RULE,
];

pub(super) fn inspect(
    workspace: &Path,
    path: &str,
    source: &str,
    syntax: Node<'_>,
) -> Vec<AgentFinding> {
    let mut hits = fastjson::inspect(workspace, path, source, syntax);
    hits.extend(fspickler::inspect(workspace, path, source, syntax));
    hits.extend(newtonsoft::inspect(workspace, path, source, syntax));
    let context =
        |namespace| Names::in_directory(namespace, workspace, Path::new(path), syntax, source);
    if source.contains("SoapFormatter") {
        let soap = context(SOAP);
        hits.extend(descendants(syntax).filter_map(|creation| {
            let ty = soap.new_type(creation, source, &["SoapFormatter"])?;
            no_arguments(creation).then(|| {
                hit(
                    &SOAP_FORMATTER,
                    path,
                    source,
                    creation,
                    [ty].into_iter()
                        .chain(soap.binding_import(ty, syntax, source)),
                )
            })
        }));
    }
    if source.contains("JavaScriptSerializer") && source.contains("SimpleTypeResolver") {
        let web = context(WEB);
        hits.extend(descendants(syntax).filter_map(|creation| {
            let serializer = web.new_type(creation, source, &["JavaScriptSerializer"])?;
            let (resolver, origin) = known_resolver(creation, source, &web)?;
            Some(hit(
                &SIMPLE_TYPE_RESOLVER,
                path,
                source,
                serializer,
                [
                    Some(resolver),
                    (resolver != origin).then_some(origin),
                    web.binding_import(serializer, syntax, source).or_else(|| {
                        web.binding_import(origin.child_by_field_name("type")?, syntax, source)
                    }),
                ]
                .into_iter()
                .flatten(),
            ))
        }));
    }
    if source.contains("BinaryServerFormatterSinkProvider") && source.contains("TypeFilterLevel") {
        let remoting = context(REMOTING);
        let levels = context(FORMATTERS);
        hits.extend(descendants(syntax).filter_map(|assignment| {
            let (left, level) = assignment_parts(assignment)?;
            let enum_owner = member_owner(level, "Full", source)?;
            if !levels.resolves(enum_owner, source, &["TypeFilterLevel"], true) {
                return None;
            }
            let creation = if left.kind() == "identifier"
                && identifier(left, source) == "TypeFilterLevel"
            {
                let initializer = assignment.parent()?;
                let creation = initializer.parent()?;
                if creation.child_by_field_name("initializer") != Some(initializer) {
                    return None;
                }
                let mut matching = children(initializer).filter(|property| {
                    assignment_parts(*property).is_some_and(|(key, _)| {
                        key.kind() == "identifier" && identifier(key, source) == "TypeFilterLevel"
                    })
                });
                if matching.next()? != assignment || matching.next().is_some() {
                    return None;
                }
                creation
            } else {
                let receiver = member_owner(left, "TypeFilterLevel", source)?;
                adjacent_local_value(receiver, assignment, source, &remoting, PROVIDER)?
            };
            let ty = remoting.new_type(creation, source, PROVIDER)?;
            no_arguments(creation).then(|| {
                hit(
                    &FULL_TYPE_FILTER,
                    path,
                    source,
                    assignment,
                    [ty, level]
                        .into_iter()
                        .chain(remoting.binding_import(ty, syntax, source))
                        .chain(levels.binding_import(enum_owner, syntax, source)),
                )
            })
        }));
    }
    hits
}

fn known_resolver<'tree>(
    creation: Node<'tree>,
    source: &str,
    names: &Names,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let argument = sole_child(creation.child_by_field_name("arguments")?)?;
    let resolver = argument_value(argument, "resolver", source)?;
    let owner = if resolver.kind() == "identifier" {
        adjacent_local_value(resolver, creation, source, names, RESOLVER_TYPES)?
    } else {
        resolver
    };
    names.new_type(owner, source, &["SimpleTypeResolver"])?;
    no_arguments(owner).then_some((resolver, owner))
}

fn argument_value<'tree>(
    argument: Node<'tree>,
    parameter: &str,
    source: &str,
) -> Option<Node<'tree>> {
    if argument.kind() != "argument"
        || argument
            .child_by_field_name("name")
            .is_some_and(|name| identifier(name, source) != parameter)
    {
        return None;
    }
    let mut cursor = argument.walk();
    if argument
        .children(&mut cursor)
        .any(|part| matches!(part.kind(), "ref" | "out" | "in"))
    {
        return None;
    }
    children(argument)
        .filter(|node| !node.is_extra())
        .next_back()
        .map(strip_parens)
}

fn string_input(value: Node<'_>, source: &str) -> bool {
    value.kind() == "string_literal"
        || local_receiver(value, source)
            .and_then(binding_type)
            .is_some_and(|ty| ty.kind() == "predefined_type" && text(ty, source) == "string")
}

fn no_arguments(creation: Node<'_>) -> bool {
    creation
        .child_by_field_name("arguments")
        .is_none_or(|arguments| !children(arguments).any(|node| node.kind() == "argument"))
}

fn generic_method(name: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if name.kind() != "generic_name" {
        return None;
    }
    let mut parts = children(name).filter(|part| !part.is_extra());
    let method = parts.next()?;
    let arguments = parts
        .next()
        .filter(|part| part.kind() == "type_argument_list")?;
    Some((method, sole_child(arguments)?))
}

fn adjacent_local_value<'tree>(
    receiver: Node<'tree>,
    expression: Node<'tree>,
    source: &str,
    names: &Names,
    types: &[&str],
) -> Option<Node<'tree>> {
    let binding = local_receiver(receiver, source)?;
    let type_name = binding_type(binding)?;
    if type_name.kind() != "implicit_type" && !names.resolves(type_name, source, types, false) {
        return None;
    }
    let declaration = binding.parent()?;
    if sole_child_declarator(declaration)? != binding {
        return None;
    }
    let previous = declaration.parent()?;
    let statement = direct_statement(expression)?;
    if previous.kind() != "local_declaration_statement"
        || previous.parent()? != statement.parent()?
    {
        return None;
    }
    let adjacent = std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling)
        .find(|node| !node.is_extra())?;
    (previous == adjacent)
        .then(|| binding_initializer(binding))
        .flatten()
}

fn direct_statement(expression: Node<'_>) -> Option<Node<'_>> {
    let owner = expression.parent()?;
    let statement = match owner.kind() {
        "expression_statement" | "return_statement" if sole_child(owner)? == expression => owner,
        "variable_declarator" if binding_initializer(owner)? == expression => {
            let decl = owner.parent()?;
            if sole_child_declarator(decl)? != owner {
                return None;
            }
            decl.parent()
                .filter(|node| node.kind() == "local_declaration_statement")?
        }
        "assignment_expression" => {
            let (target, value) = assignment_parts(owner)?;
            if target.kind() != "identifier" || value != expression {
                return None;
            }
            owner
                .parent()
                .filter(|node| node.kind() == "expression_statement")?
        }
        _ => return None,
    };
    (statement.parent()?.kind() == "block").then_some(statement)
}

fn sole_child_declarator(declaration: Node<'_>) -> Option<Node<'_>> {
    if declaration.kind() != "variable_declaration" {
        return None;
    }
    let mut bindings = children(declaration).filter(|node| node.kind() == "variable_declarator");
    let binding = bindings.next()?;
    bindings.next().is_none().then_some(binding)
}

fn assignment_parts(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if node.kind() != "assignment_expression" || node.child_by_field_name("operator")?.kind() != "="
    {
        return None;
    }
    Some((
        node.child_by_field_name("left")?,
        expression_field(node, "right")?,
    ))
}

fn hit<'tree>(
    rule: &Rule,
    path: &str,
    source: &str,
    anchor: Node<'tree>,
    evidence: impl IntoIterator<Item = Node<'tree>>,
) -> AgentFinding {
    let mut hit = rule.finding(
        location(path, anchor, source),
        evidence
            .into_iter()
            .filter(|node| *node != anchor)
            .map(|node| location(path, node, source))
            .collect(),
    );
    if let Some(metadata) = hit.meta.as_mut() {
        metadata.insert("cwe".into(), serde_json::json!(["CWE-502"]));
    }
    hit
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn requires_resolved_formatter_types_and_the_explicit_setting() {
        let source = r#"using System.Web.Script.Serialization;
using System.Runtime.Serialization.Formatters;
using System.Runtime.Serialization.Formatters.Soap;
using System.Runtime.Remoting.Channels;
using fastJSON;
class RecordReader {
    void Read(string json) {
        var soap = new SoapFormatter();
        var simple = new JavaScriptSerializer(new SimpleTypeResolver());
        var resolver = new SimpleTypeResolver();
        var indirect = new JavaScriptSerializer(resolver: resolver);
        var clean = new JavaScriptSerializer();
        var init = new BinaryServerFormatterSinkProvider { TypeFilterLevel = TypeFilterLevel.Full };
        var direct = new BinaryServerFormatterSinkProvider();
        direct.TypeFilterLevel = TypeFilterLevel.Full;
        var low = new BinaryServerFormatterSinkProvider { TypeFilterLevel = TypeFilterLevel.Low };
        JSON.ToObject(json, new JSONParameters { BadListTypeChecking = false });
        JSON.ToObject<object>(json, new JSONParameters { BadListTypeChecking = false });
        JSON.ToObject(json, new JSONParameters { BadListTypeChecking = true });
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
        let mut identities = hits
            .iter()
            .map(|hit| {
                (
                    hit.location.range.start_line,
                    hit.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect::<Vec<_>>();
        identities.sort_unstable();
        assert_eq!(
            identities,
            [
                (8, SOAP_FORMATTER.id),
                (9, SIMPLE_TYPE_RESOLVER.id),
                (11, SIMPLE_TYPE_RESOLVER.id),
                (13, FULL_TYPE_FILTER.id),
                (15, FULL_TYPE_FILTER.id),
                (17, fastjson::RULE.id),
                (18, fastjson::RULE.id),
            ],
        );
    }
}
