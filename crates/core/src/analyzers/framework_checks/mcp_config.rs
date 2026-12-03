use std::path::Path;

use autoreview_schema::{AgentFinding, Location, Side};
use tree_sitter::{Node, Parser};

use super::{text, Rule};
use crate::analyzers::{
    artifact_policy::{read_snapshot_file, source_lines},
    sensitive_excerpts::SensitiveExcerpts,
};

pub const RULE_ID: &str = "mcp-config-literal-credential";

pub(super) const RULE: Rule = Rule {
    id: RULE_ID,
    category: "security",
    subcategories: &["secrets.hardcoded-credentials"],
    title: "MCP server configuration contains a literal credential",
    message: "Supply the credential through a runtime environment variable or secrets manager. Rotate it if it was exposed.",
    reference: "https://modelcontextprotocol.io/specification/draft/basic/security_best_practices",
};

pub(super) fn run(
    root: &Path,
    paths: &[String],
    sensitive: &mut SensitiveExcerpts,
) -> Vec<AgentFinding> {
    let mut files = paths.iter().filter(|path| is_target(path)).peekable();
    if files.peek().is_none() {
        return Vec::new();
    }
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_json::LANGUAGE.into())
        .is_err()
    {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for path in files {
        let Some(source) = read_snapshot_file(&root, Path::new(path)) else {
            continue;
        };
        let Some(tree) = parser.parse(&source, None) else {
            continue;
        };
        let document = tree.root_node();
        if document.has_error() {
            continue;
        }
        let mut cursor = document.walk();
        let mut values = document
            .named_children(&mut cursor)
            .filter(|child| child.kind() != "comment");
        if let (Some(config), None) = (values.next(), values.next()) {
            inspect(path, &source, config, sensitive, &mut findings);
        }
    }
    findings
}

fn is_target(path: &str) -> bool {
    Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            name == "claude_desktop_config.json" || name.ends_with(".json") && name.contains("mcp")
        })
}

fn inspect(
    path: &str,
    source: &str,
    config: Node<'_>,
    sensitive: &mut SensitiveExcerpts,
    findings: &mut Vec<AgentFinding>,
) {
    let servers = members(config).filter_map(|(key, value)| {
        let key = string(key, source)?;
        matches!(key.as_str(), "servers" | "mcpServers").then_some(value)
    });
    let settings = servers
        .flat_map(members)
        .flat_map(|(_, server)| members(server))
        .filter_map(|(key, value)| match string(key, source)?.as_str() {
            "env" => Some((value, false)),
            "headers" => Some((value, true)),
            _ => None,
        });
    for (settings, headers) in settings {
        for (_, value) in members(settings) {
            let Some(literal) = string(value, source) else {
                continue;
            };
            let token = if headers {
                bearer_token(&literal).unwrap_or(&literal)
            } else {
                &literal
            };
            if !is_credential(token) {
                continue;
            }
            let range = source_lines(source, &value.byte_range());
            sensitive.add(path, range);
            findings.push(RULE.finding(
                Location {
                    path: path.into(),
                    range,
                    snippet: "MCP credential value [redacted]".into(),
                    side: Side::New,
                },
                Vec::new(),
            ));
        }
    }
}

fn members(object: Node<'_>) -> impl Iterator<Item = (Node<'_>, Node<'_>)> {
    // Node child indices preserve source order and allow the iterator to own its state.
    (0..object.named_child_count())
        .filter(move |_| object.kind() == "object")
        .filter_map(move |index| {
            let pair = object.named_child(index as u32)?;
            Some((
                pair.child_by_field_name("key")?,
                pair.child_by_field_name("value")?,
            ))
        })
}

fn string(node: Node<'_>, source: &str) -> Option<String> {
    (node.kind() == "string")
        .then(|| serde_json::from_str(text(node, source)).ok())
        .flatten()
}

fn bearer_token(value: &str) -> Option<&str> {
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim_start_matches(' '))
}

fn is_credential(value: &str) -> bool {
    [
        ("sk-ant-", "-"),
        ("sk-proj-", "-"),
        ("sk-", ""),
        ("hf_", ""),
        ("AIza", "-_"),
    ]
    .into_iter()
    .any(|(prefix, extra)| {
        value.strip_prefix(prefix).is_some_and(|body| {
            body.len() >= 20
                && body
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || extra.as_bytes().contains(&byte))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_schema::{PatchSafety, Suggestion};

    #[test]
    fn recognizes_the_pinned_credential_formats() {
        for (prefix, body) in [
            ("sk-", "A1"),
            ("sk-ant-", "A-"),
            ("sk-proj-", "1-"),
            ("hf_", "b9"),
            ("AIza", "_-"),
        ] {
            assert!(is_credential(&format!("{prefix}{}", body.repeat(10))));
            assert!(!is_credential(&format!("{prefix}{}", body.repeat(9))));
        }
        assert!(!is_credential(&format!("hf_{}", "_b".repeat(10))));
    }

    #[test]
    fn confines_findings_to_server_settings_and_redacts_overlapping_findings() {
        let repo = tempfile::tempdir().unwrap();
        let env = format!("sk-{}", "A7".repeat(10));
        let header = format!("hf_{}", "B8".repeat(10));
        let source = format!(
            r#"{{
  "servers": {{"local": {{"env": {{
    // JSON with comments, as used in editor MCP configuration.
    "OPENAI_API_KEY": "{env}",
    "API_KEY": "${{input:apiKey}}"
  }}}}}},
  "mcpServers": {{"remote": {{"headers": {{"Authorization": "bEaReR {header}"}}}}}},
  "metadata": {{"token": "{env}"}}
}}"#,
        );
        let path = "mcp.json";
        std::fs::write(repo.path().join(path), &source).unwrap();
        std::fs::write(repo.path().join("other.json"), source).unwrap();
        std::fs::write(repo.path().join("other-mcp.json"), "{bad json}").unwrap();
        let mut sensitive = SensitiveExcerpts::default();
        let findings = run(
            repo.path(),
            &[path.into(), "other.json".into(), "other-mcp.json".into()],
            &mut sensitive,
        );
        assert_eq!(
            findings
                .iter()
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            [4, 7]
        );
        let serialized = serde_json::to_string(&findings).unwrap();
        assert!(!serialized.contains(&env));
        assert!(!serialized.contains(&header));

        let mut overlapping = findings[0].clone();
        overlapping.location.snippet = env.clone();
        overlapping.message = env.clone();
        overlapping.suggestion = Some(Suggestion {
            description: env.clone(),
            patch: None,
            safety: PatchSafety::NeedsReview,
        });
        sensitive.redact_details(std::slice::from_mut(&mut overlapping));
        assert!(!serde_json::to_string(&overlapping).unwrap().contains(&env));
    }
}
