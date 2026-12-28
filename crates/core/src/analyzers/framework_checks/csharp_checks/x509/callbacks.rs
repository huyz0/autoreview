use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{children, expression_field, is_trivia, sole_child};
use super::{descendants, identifier, location, member_owner, strip_parens, Names, Rule};

const PROPERTY: &str = "ServerCertificateCustomValidationCallback";

pub(in crate::analyzers::framework_checks) const SUBJECT_ONLY: Rule = Rule {
    id: "csharp-httpclient-certificate-subject-only-validation",
    category: "security",
    subcategories: &["network.tls"],
    title: "HttpClientHandler validates a server certificate by subject alone",
    message: "Keep .NET's certificate chain and endpoint identity checks. Apply any additional subject requirement only after the platform checks pass.",
    reference: "https://learn.microsoft.com/en-us/dotnet/api/system.net.http.httpclienthandler.servercertificatecustomvalidationcallback",
};

pub(in crate::analyzers::framework_checks::csharp_checks) fn inspect(
    workspace: &Path,
    path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<AgentFinding> {
    if !source.contains(PROPERTY) || !source.contains("Subject") {
        return Vec::new();
    }
    let names = Names::in_directory("System.Net.Http", workspace, Path::new(path), root, source);
    descendants(root)
        .filter_map(|handler| {
            let ty = names.new_type(handler, source, &["HttpClientHandler"])?;
            let initializer = handler.child_by_field_name("initializer")?;
            let mut overrides = children(initializer).filter_map(|assignment| {
                let property = assignment.child_by_field_name("left")?;
                (assignment.kind() == "assignment_expression"
                    && property.kind() == "identifier"
                    && identifier(property, source) == PROPERTY)
                    .then_some((assignment, property))
            });
            let (assignment, property) = overrides.next()?;
            if overrides.next().is_some()
                || assignment.child_by_field_name("operator")?.kind() != "="
            {
                return None;
            }
            let callback = expression_field(assignment, "right")?;
            if callback.kind() != "lambda_expression"
                || callback.child_by_field_name("type").is_some()
            {
                return None;
            }
            let certificate = certificate_parameter(callback, source)?;
            let predicate = returned_expression(callback)?;
            let comparison =
                subject_comparison(predicate, identifier(certificate, source), source)?;
            let evidence = [ty, property, certificate]
                .into_iter()
                .map(|node| location(path, node, source))
                .collect();
            let mut finding = SUBJECT_ONLY.finding(location(path, comparison, source), evidence);
            if let Some(metadata) = &mut finding.meta {
                metadata.insert("cwe".into(), serde_json::json!(["CWE-295"]));
            }
            Some(finding)
        })
        .collect()
}

fn certificate_parameter<'tree>(callback: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let parameters = callback.child_by_field_name("parameters")?;
    if parameters.kind() != "parameter_list" {
        return None;
    }
    let parameters: Vec<_> = children(parameters)
        .filter(|node| !is_trivia(node))
        .collect();
    let [_, certificate, _, _] = parameters.as_slice() else {
        return None;
    };
    if parameters.iter().any(|node| {
        node.kind() != "parameter"
            || node.child_by_field_name("type").is_some()
            || children(*node).any(|part| part.kind() == "modifier")
    }) {
        return None;
    }
    let name = certificate.child_by_field_name("name")?;
    let spelling = identifier(name, source);
    (spelling != "_"
        && parameters
            .iter()
            .filter(|parameter| {
                parameter
                    .child_by_field_name("name")
                    .is_some_and(|id| identifier(id, source) == spelling)
            })
            .count()
            == 1)
        .then_some(name)
}

fn returned_expression(callback: Node<'_>) -> Option<Node<'_>> {
    let body = callback.child_by_field_name("body")?;
    if body.kind() != "block" {
        return Some(strip_parens(body));
    }
    let statement = sole_child(body)?;
    if statement.kind() != "return_statement" {
        return None;
    }
    sole_child(statement).map(strip_parens)
}

fn subject_comparison<'tree>(
    expression: Node<'tree>,
    certificate: &str,
    source: &str,
) -> Option<Node<'tree>> {
    let (left, operator, right) = binary(expression)?;
    if operator == "&&" {
        let (left, operator, right) = if non_null(left, certificate, source) {
            binary(right)?
        } else if non_null(right, certificate, source) {
            binary(left)?
        } else {
            return None;
        };
        return matches_subject(left, operator, right, certificate, source).then_some(expression);
    }
    matches_subject(left, operator, right, certificate, source).then_some(expression)
}

fn binary(node: Node<'_>) -> Option<(Node<'_>, &str, Node<'_>)> {
    if node.kind() != "binary_expression" {
        return None;
    }
    Some((
        expression_field(node, "left")?,
        node.child_by_field_name("operator")?.kind(),
        expression_field(node, "right")?,
    ))
}

fn non_null(node: Node<'_>, certificate: &str, source: &str) -> bool {
    binary(node).is_some_and(|(left, op, right)| {
        op == "!="
            && ((is_certificate(left, certificate, source) && right.kind() == "null_literal")
                || (is_certificate(right, certificate, source) && left.kind() == "null_literal"))
    })
}

fn matches_subject(
    left: Node<'_>,
    operator: &str,
    right: Node<'_>,
    certificate: &str,
    source: &str,
) -> bool {
    if !matches!(operator, "==" | "!=") {
        return false;
    }
    [(left, right), (right, left)]
        .into_iter()
        .any(|(subject, expected)| {
            if expected.kind() != "string_literal" {
                return false;
            }
            member_owner(subject, "Subject", source)
                .or_else(|| {
                    let name = member_owner(subject, "Name", source)?;
                    member_owner(name, "SubjectName", source)
                })
                .is_some_and(|owner| is_certificate(strip_parens(owner), certificate, source))
        })
}

fn is_certificate(node: Node<'_>, certificate: &str, source: &str) -> bool {
    node.kind() == "identifier" && identifier(node, source) == certificate
}

#[cfg(test)]
mod tests {
    use autoreview_langsupport::{parser_for, Language};

    use super::*;

    #[test]
    fn checks_only_stock_callbacks_whose_acceptance_depends_on_the_certificate_subject() {
        let workspace = tempfile::tempdir().unwrap();
        let source = r#"using System.Net.Http;
using System.Net.Security;
class Example {
    HttpClientHandler First() => new HttpClientHandler {
        ServerCertificateCustomValidationCallback = (_, certificate, _, _) =>
            certificate != null && certificate.SubjectName.Name == "CN=report"
    };
    HttpClientHandler Second() => new HttpClientHandler {
        ServerCertificateCustomValidationCallback = (request, certificate, chain, errors) => {
            return "CN=report" == certificate.Subject;
        }
    };
    HttpClientHandler StockChecksKept() => new HttpClientHandler {
        ServerCertificateCustomValidationCallback = (_, certificate, _, errors) =>
            errors == SslPolicyErrors.None && certificate.Subject == "CN=report"
    };
    Fake FakeCallback() => new Fake {
        ServerCertificateCustomValidationCallback = (_, certificate, _, _) =>
            certificate.Subject == "CN=report"
    };
}
"#;
        let tree = parser_for(Language::CSharp)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let hits = inspect(workspace.path(), "Example.cs", source, tree.root_node());
        let lines: Vec<_> = hits
            .iter()
            .map(|hit| hit.location.range.start_line)
            .collect();
        assert_eq!(lines, [6, 10]);
        assert!(hits
            .iter()
            .all(|hit| hit.related_locations.as_ref().unwrap().len() == 3));
    }
}
