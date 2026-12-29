use std::path::Path;

use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::{
    binding_initializer, binding_type, children, descendants, enclosing_method, identifier,
    is_trivia, local_receiver, location, member_owner, names::Names, strip_parens, text, Rule,
};

const NAMESPACE: &str = "System.Security.Cryptography.X509Certificates";
const CERTIFICATE: &[&str] = &["X509Certificate2"];

mod callbacks;
pub(super) use callbacks::inspect as inspect_callbacks;
pub(in crate::analyzers::framework_checks) use callbacks::SUBJECT_ONLY;

pub(in crate::analyzers::framework_checks) const PRIVATE_KEY: Rule = Rule {
    id: "csharp-x509certificate2-obsolete-private-key",
    category: "maintainability",
    subcategories: &["api.deprecated"],
    title: "Code uses the obsolete X509Certificate2.PrivateKey property",
    message: "Use the certificate API for the specific key algorithm, such as GetRSAPrivateKey or GetECDsaPrivateKey. Use CopyWithPrivateKey to associate a key with a new certificate.",
    reference: "https://learn.microsoft.com/en-us/dotnet/fundamentals/syslib-diagnostics/syslib0028",
};

pub(super) fn inspect(
    workspace: &Path,
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if !source.contains("PrivateKey") || !source.contains("X509Certificate2") {
        return Vec::new();
    }
    let names = Names::in_directory(NAMESPACE, workspace, Path::new(path), root, source);
    descendants(root)
        .filter_map(|access| {
            let property = access.child_by_field_name("name")?;
            if property.kind() != "identifier" || identifier(property, source) != "PrivateKey" {
                return None;
            }
            let receiver = match access.kind() {
                "member_access_expression" => member_owner(access, text(property, source), source)?,
                "member_binding_expression" => conditional_receiver(access)?,
                _ => return None,
            };
            if name_only(access, source) {
                return None;
            }
            let ty = certificate_type(strip_parens(receiver), source, &names)?;
            let mut hit = PRIVATE_KEY.finding(
                location(path, property, source),
                [Some(ty), names.binding_import(ty, root, source)]
                    .into_iter()
                    .flatten()
                    .map(|node| location(path, node, source))
                    .collect(),
            );
            hit.severity = Severity::Low;
            Some(hit)
        })
        .collect()
}

fn certificate_type<'tree>(
    receiver: Node<'tree>,
    source: &str,
    names: &Names,
) -> Option<Node<'tree>> {
    match receiver.kind() {
        "object_creation_expression" => return names.new_type(receiver, source, CERTIFICATE),
        "cast_expression" => {
            return explicit_type(receiver.child_by_field_name("type")?, names, source)
        }
        "element_access_expression" => return indexed_certificate_type(receiver, source, names),
        "identifier" => {}
        _ => return None,
    }
    if let Some(binding) = local_receiver(receiver, source) {
        let ty = binding_type(binding)?;
        if ty.kind() == "implicit_type" {
            return names.new_type(binding_initializer(binding)?, source, CERTIFICATE);
        }
        return explicit_type(ty, names, source);
    }
    let method = enclosing_method(receiver)?;
    std::iter::successors(receiver.parent(), Node::parent)
        .take_while(|ancestor| *ancestor != method)
        .filter(|ancestor| ancestor.kind() == "foreach_statement")
        .find_map(|statement| {
            let name = statement.child_by_field_name("left")?;
            let inside_body = statement
                .child_by_field_name("body")?
                .byte_range()
                .contains(&receiver.start_byte());
            (inside_body
                && name.kind() == "identifier"
                && identifier(name, source) == identifier(receiver, source))
            .then_some(statement)
        })
        .and_then(|statement| explicit_type(statement.child_by_field_name("type")?, names, source))
}

fn indexed_certificate_type<'tree>(
    receiver: Node<'tree>,
    source: &str,
    names: &Names,
) -> Option<Node<'tree>> {
    let owner = strip_parens(receiver.child_by_field_name("expression")?);
    let ty = binding_type(local_receiver(owner, source)?)?;
    let arguments = receiver.child_by_field_name("subscript")?;
    let mut arguments = children(arguments).filter(|node| !is_trivia(node));
    let argument = arguments.next()?;
    if arguments.next().is_some() || argument.child_by_field_name("name").is_some() {
        return None;
    }
    let index = strip_parens(children(argument).find(|node| !is_trivia(node))?);
    let scalar_index = match index.kind() {
        "integer_literal" => true,
        "identifier" => local_receiver(index, source)
            .and_then(binding_type)
            .is_some_and(|ty| ty.kind() == "predefined_type" && text(ty, source) == "int"),
        _ => false,
    };
    if !scalar_index {
        return None;
    }
    if ty.kind() == "array_type" {
        let rank = ty.child_by_field_name("rank")?;
        if rank
            .children(&mut rank.walk())
            .any(|part| part.kind() == ",")
        {
            return None;
        }
        return explicit_type(ty.child_by_field_name("type")?, names, source);
    }
    names
        .resolves(ty, source, &["X509Certificate2Collection"], false)
        .then_some(ty)
}

fn explicit_type<'tree>(ty: Node<'tree>, names: &Names, source: &str) -> Option<Node<'tree>> {
    let ty = if ty.kind() == "nullable_type" {
        ty.child_by_field_name("type")?
    } else {
        ty
    };
    names.resolves(ty, source, CERTIFICATE, false).then_some(ty)
}

fn name_only(node: Node<'_>, source: &str) -> bool {
    std::iter::successors(node.parent(), Node::parent)
        .take_while(|parent| !matches!(parent.kind(), "block" | "lambda_expression"))
        .any(|parent| {
            parent.kind() == "invocation_expression"
                && parent
                    .child_by_field_name("function")
                    .is_some_and(|name| text(name, source) == "nameof")
        })
}

/// What `.Name` in `value?.Name` belongs to. More can follow it, as in
/// `value?.Name?.Other` and `value?.Name.Call()`.
fn conditional_receiver(member: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(member.parent(), Node::parent)
        .filter(|node| node.kind() == "conditional_access_expression")
        .filter_map(|access| access.child_by_field_name("condition"))
        .find(|condition| condition.end_byte() <= member.start_byte())
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn checks_only_a_resolved_certificate_property_access() {
        let source = r#"using System.Security.Cryptography.X509Certificates;
class KeyUse {
    void Read(X509Certificate2 certificate, X509Certificate2Collection collection) {
        _ = certificate.PrivateKey;
        _ = nameof(certificate.PrivateKey);
        _ = certificate.GetRSAPrivateKey();
        foreach (X509Certificate2 member in collection) {
            _ = member?.PrivateKey;
        }
        var local = new X509Certificate2();
        _ = local.PrivateKey;
        local?.PrivateKey.ToString();
        _ = local?.PrivateKey?.KeySize;
        _ = local?.Other(collection)?.PrivateKey;
    }
}
"#;
        let dir = tempfile::tempdir().unwrap();
        let tree = parser_for(Language::CSharp)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let hits = inspect(dir.path(), "KeyUse.cs", source, tree.root_node());
        assert_eq!(
            hits.iter()
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            [4, 8, 11, 12, 13],
        );
    }
}
