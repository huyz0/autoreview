use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    descendants,
    kotlin_syntax::{assignment, block, declared_name, statements},
    location, text, Rule,
};
use crate::analyzers::sensitive_excerpts::SensitiveExcerpts;

pub(super) const RULE: Rule = Rule {
    id: "gradle-kotlin-maven-literal-password",
    category: "security",
    subcategories: &["secrets.hardcoded-credentials"],
    title: "Gradle Kotlin DSL embeds a Maven repository password",
    message: "Remove the embedded password and load the credential from a protected Gradle property or runtime secret. Rotate the committed password.",
    reference: "https://docs.gradle.org/current/userguide/supported_repository_protocols.html#sec:handling_credentials",
};

const DSL: &[&str] = &[
    "repositories",
    "maven",
    "credentials",
    "password",
    "java",
    "System",
];

pub(super) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    sensitive: &mut SensitiveExcerpts,
) -> Vec<AgentFinding> {
    if !source.contains("credentials")
        || !source.contains("password")
        || Path::new(path)
            .file_name()
            .is_none_or(|name| name != "build.gradle.kts")
        || root.has_error()
        || descendants(root)
            .filter_map(declared_name)
            .any(|name| DSL.contains(&text(name, source).trim_matches('`')))
        || statements(root).any(|node| shadows_dsl(node, source))
    {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for repositories in statements(root).filter_map(|call| block(call, "repositories", source)) {
        for maven_call in statements(repositories) {
            let Some(maven) = block(maven_call, "maven", source) else {
                continue;
            };
            for credential_call in statements(maven) {
                let Some(credentials) = block(credential_call, "credentials", source) else {
                    continue;
                };
                for statement in statements(credentials) {
                    let Some(("password", value)) = assignment(statement, source) else {
                        continue;
                    };
                    let Some((literal, environment)) =
                        embedded_password(value, statement, credential_call, source)
                    else {
                        continue;
                    };
                    let mut anchor = location(path, statement, source);
                    sensitive.add(path, anchor.range.clone());
                    sensitive.add(path, location(path, literal, source).range);
                    anchor.snippet = "Maven repository password supplied from source".into();
                    let mut related = Vec::new();
                    for (node, caption) in [
                        (maven_call.named_child(0), "Gradle Maven repository"),
                        (credential_call.named_child(0), "Maven credentials block"),
                        (environment, "Environment lookup bound here"),
                    ] {
                        if let Some(node) = node {
                            let mut evidence = location(path, node, source);
                            evidence.snippet = caption.into();
                            related.push(evidence);
                        }
                    }
                    findings.push(RULE.finding(anchor, related));
                }
            }
        }
    }
    findings
}

fn shadows_dsl(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "import" {
        return false;
    }
    if node
        .children(&mut node.walk())
        .any(|child| child.kind() == "*")
    {
        return true;
    }
    let mut names = statements(node);
    let Some(qualified) = names.next().map(|name| text(name, source)) else {
        return true;
    };
    let alias = names.next().map_or_else(
        || qualified.rsplit('.').next().unwrap_or(qualified),
        |alias| text(alias, source),
    );
    let alias = alias.trim_matches('`');
    DSL.contains(&alias) && !(alias == "System" && qualified == "java.lang.System")
}

fn embedded_password<'tree>(
    value: Node<'tree>,
    statement: Node<'tree>,
    credentials: Node<'tree>,
    source: &str,
) -> Option<(Node<'tree>, Option<Node<'tree>>)> {
    if plain_string(value, source).is_some_and(|literal| !literal.trim().is_empty()) {
        return Some((value, None));
    }
    if value.kind() != "binary_expression" || value.child_by_field_name("operator")?.kind() != "?:"
    {
        return None;
    }
    let fallback = value.child_by_field_name("right")?;
    if plain_string(fallback, source)?.trim().is_empty() {
        return None;
    }
    let runtime = value.child_by_field_name("left")?;
    if getenv(runtime, source, true) {
        return Some((fallback, None));
    }
    if runtime.kind() != "index_expression" {
        return None;
    }
    let mut parts = statements(runtime);
    let name = parts
        .next()
        .filter(|receiver| receiver.kind() == "identifier")?;
    plain_string(parts.next()?, source)?;
    if parts.next().is_some() {
        return None;
    }
    let name = text(name, source);
    let earlier = |node: Node<'tree>| {
        std::iter::successors(node.prev_named_sibling(), Node::prev_named_sibling)
    };
    for candidate in earlier(statement).chain(earlier(credentials)) {
        if assignment(candidate, source).is_some_and(|(target, _)| target == name) {
            return None;
        }
        if candidate.kind() != "property_declaration" {
            continue;
        }
        let mut parts = statements(candidate);
        let Some(variable) = parts
            .next()
            .filter(|node| node.kind() == "variable_declaration")
        else {
            continue;
        };
        if !declared_name(variable).is_some_and(|binding| text(binding, source) == name) {
            continue;
        }
        let is_val = candidate
            .children(&mut candidate.walk())
            .any(|child| child.kind() == "val");
        let initializer = parts.next()?;
        return (is_val && parts.next().is_none() && getenv(initializer, source, false))
            .then_some((fallback, Some(candidate)));
    }
    None
}

fn getenv(call: Node<'_>, source: &str, with_key: bool) -> bool {
    if call.kind() != "call_expression" {
        return false;
    }
    let mut parts = statements(call);
    let (Some(callee), Some(arguments)) = (parts.next(), parts.next()) else {
        return false;
    };
    if parts.next().is_some()
        || arguments.kind() != "value_arguments"
        || !matches!(
            text(callee, source),
            "System.getenv" | "java.lang.System.getenv"
        )
    {
        return false;
    }
    let mut args = statements(arguments);
    if !with_key {
        return args.next().is_none();
    }
    let Some(arg) = args.next().filter(|arg| arg.kind() == "value_argument") else {
        return false;
    };
    let mut expr = statements(arg);
    expr.next()
        .and_then(|node| plain_string(node, source))
        .is_some()
        && expr.next().is_none()
        && args.next().is_none()
}

fn plain_string<'source>(node: Node<'_>, source: &'source str) -> Option<&'source str> {
    if node.kind() != "string_literal" {
        return None;
    }
    let value = text(node, source).strip_prefix('"')?.strip_suffix('"')?;
    (!value.contains(['$', '"', '\\', '\r', '\n'])).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn checks_bound_kotlin_maven_passwords_and_apache_constructors() {
        let workspace = tempfile::tempdir().unwrap();
        let build = "build.gradle.kts";
        let shadowed_build = "shadowed/build.gradle.kts";
        let apache = "Client.kt";
        std::fs::write(
            workspace.path().join(build),
            r#"repositories {
    maven {
        val env = System.getenv()
        credentials {
            password = env["APP_REPO_KEY"] ?: "fixture-canary-gradle-fallback"
            password = System.getenv("APP_REPO_KEY")
            password = "fixture-canary-gradle-direct"
        }
    }
}
"#,
        )
        .unwrap();
        std::fs::create_dir(workspace.path().join("shadowed")).unwrap();
        std::fs::write(
            workspace.path().join(shadowed_build),
            r#"import fixture.dsl.*
repositories {
    maven {
        credentials {
            password = "fixture-canary-gradle-shadow"
        }
    }
}
"#,
        )
        .unwrap();
        std::fs::write(
            workspace.path().join(apache),
            r#"import org.apache.http.impl.client.DefaultHttpClient as LegacyClient
fun imported() = LegacyClient()
fun qualified() = org.apache.http.impl.client.DefaultHttpClient()
"#,
        )
        .unwrap();
        let hits = run_framework_checks(
            workspace.path(),
            &[build.into(), apache.into(), shadowed_build.into()],
        );
        let gradle: Vec<_> = hits
            .iter()
            .filter(|hit| hit.source.rule_id.as_deref() == Some(RULE.id))
            .collect();
        assert_eq!(
            gradle
                .iter()
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            [5, 7]
        );
        assert!(!serde_json::to_string(&gradle)
            .unwrap()
            .contains("fixture-canary-gradle"));
        assert!(gradle[0]
            .related_locations
            .as_ref()
            .unwrap()
            .iter()
            .any(|site| site.range.start_line == 3));
        let apache: Vec<_> = hits
            .iter()
            .filter(|hit| {
                hit.source.rule_id.as_deref() == Some("kotlin-apache-default-httpclient-deprecated")
            })
            .collect();
        assert_eq!(
            apache
                .iter()
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            [2, 3]
        );
        assert_eq!(
            apache[0].related_locations.as_ref().unwrap()[0]
                .range
                .start_line,
            1
        );
    }
}
