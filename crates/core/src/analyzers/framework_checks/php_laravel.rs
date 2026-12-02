use std::path::Path;

use tree_sitter::Node;

use super::super::artifact_policy::read_snapshot_file;
use super::{children, location, text, AgentFinding, Rule};

pub(super) const SESSION_HTTP_ONLY: Rule = Rule {
    id: "php-laravel-session-cookie-disables-http-only",
    category: "security",
    subcategories: &["web.cookie-security"],
    title: "Laravel session configuration disables HttpOnly",
    message: "The session configuration explicitly sets http_only to false, which allows browser scripts to read the session cookie when this setting is active. Set http_only to true unless script access is required.",
    reference: "https://github.com/laravel/framework/blob/13.x/config/session.php",
};

pub(super) fn inspect(
    root: &Path,
    path: &str,
    source: &str,
    program: Node<'_>,
) -> Option<AgentFinding> {
    let file = Path::new(path);
    let directory = file.parent()?;
    if file.file_name()?.to_str()? != "session.php" || directory.file_name()?.to_str()? != "config"
    {
        return None;
    }

    let array = returned_array(program, source)?;
    let entry = disabled_http_only_entry(array, source)?;
    let composer_path = directory.parent()?.join("composer.json");
    let manifest = read_snapshot_file(&root.canonicalize().ok()?, &composer_path)?;
    let manifest: serde_json::Value = serde_json::from_str(&manifest).ok()?;
    let dependency = manifest
        .get("require")?
        .get("laravel/framework")?
        .as_str()?;
    (!dependency.trim().is_empty())
        .then(|| SESSION_HTTP_ONLY.finding(location(path, entry, source), Vec::new()))
}

fn returned_array<'tree>(program: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let statement = children(program).find(|node| {
        !node.is_extra()
            && !matches!(node.kind(), "php_tag" | "namespace_use_declaration")
            && !is_strict_types_declaration(*node, source)
    })?;
    if statement.kind() != "return_statement" {
        return None;
    }
    let array = expression(children(statement).find(|node| !node.is_extra())?)?;
    (array.kind() == "array_creation_expression").then_some(array)
}

fn is_strict_types_declaration(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "declare_statement" || !text(node, source).trim_end().ends_with(';') {
        return false;
    }
    let mut parts = children(node).filter(|child| !child.is_extra());
    let Some(directive) = parts
        .next()
        .filter(|child| child.kind() == "declare_directive")
    else {
        return false;
    };
    let directive: String = text(directive, source).split_whitespace().collect();
    parts.next().is_none() && matches!(directive.as_str(), "strict_types=0" | "strict_types=1")
}

fn expression(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        node = children(node).find(|child| !child.is_extra())?;
    }
    Some(node)
}

fn disabled_http_only_entry<'tree>(array: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    // PHP uses the last assignment to a key. An unknown later key or spread could override it.
    for item in children(array).rev().filter(|node| !node.is_extra()) {
        if item.kind() != "array_element_initializer" {
            return None;
        }
        let mut parts = children(item).filter(|node| !node.is_extra());
        let key = parts.next()?;
        let Some(value) = parts.next() else {
            if key.kind() == "variadic_unpacking" {
                return None;
            }
            continue;
        };
        let key = expression(key)?;
        if matches!(key.kind(), "integer" | "float" | "boolean" | "null") {
            continue;
        }
        if plain_string(key, source)? != "http_only" {
            continue;
        }
        let value = expression(value)?;
        return (value.kind() == "boolean" && text(value, source).eq_ignore_ascii_case("false"))
            .then_some(item);
    }
    None
}

fn plain_string<'source>(node: Node<'_>, source: &'source str) -> Option<&'source str> {
    let quote = match node.kind() {
        "string" => '\'',
        "encapsed_string" => '"',
        _ => return None,
    };
    let contents = text(node, source)
        .strip_prefix(quote)?
        .strip_suffix(quote)?;
    (!contents.contains('\\') && (quote == '\'' || !contents.contains('$'))).then_some(contents)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn detects_only_effective_literal_httponly_false_in_laravel_session_config() {
        const LARAVEL: &str = r#"{"require":{"laravel/framework":"^13.0"}}"#;
        const OTHER: &str = r#"{"require":{"another/package":"^1.0"}}"#;
        const DEV_ONLY: &str = r#"{"require-dev":{"laravel/framework":"^13.0"}}"#;
        let cases = [
            (
                "direct/config/session.php",
                LARAVEL,
                "<?php\nuse Illuminate\\Support\\Str;\nreturn [\n 'http_only' => false,\n 'driver' => env('SESSION_DRIVER'),\n];",
                Some(4),
            ),
            (
                "legacy/config/session.php",
                LARAVEL,
                "<?php\ndeclare(strict_types=1);\nreturn (array(\n \"http_only\" => (FALSE),\n));",
                Some(4),
            ),
            (
                "overrides/config/session.php",
                LARAVEL,
                "<?php return ['http_only' => true, ...['driver' => 'database'], 'http_only' => false];",
                Some(1),
            ),
            (
                "first-return/config/session.php",
                LARAVEL,
                "<?php\nreturn ['http_only' => false];\nreturn ['http_only' => true];",
                Some(2),
            ),
            (
                "scalar-keys/config/session.php",
                LARAVEL,
                "<?php return ['http_only' => false, 2 => 'two', true => 'one', null => 'empty'];",
                Some(1),
            ),
            (
                "overwritten/config/session.php",
                LARAVEL,
                "<?php return ['http_only' => false, 'http_only' => true];",
                None,
            ),
            (
                "spread/config/session.php",
                LARAVEL,
                "<?php return ['http_only' => false, ...$defaults];",
                None,
            ),
            (
                "dynamic/config/session.php",
                LARAVEL,
                "<?php return ['http_only' => false, $option => true];",
                None,
            ),
            (
                "environment/config/session.php",
                LARAVEL,
                "<?php return ['http_only' => env('SESSION_HTTP_ONLY', false)];",
                None,
            ),
            (
                "unreachable/config/session.php",
                LARAVEL,
                "<?php return ['http_only' => true];\nreturn ['http_only' => false];",
                None,
            ),
            (
                "conditional/config/session.php",
                LARAVEL,
                "<?php if ($local) { return ['http_only' => true]; }\nreturn ['http_only' => false];",
                None,
            ),
            (
                "different-key/config/session.php",
                LARAVEL,
                "<?php return ['Http_Only' => false];",
                None,
            ),
            (
                "different-path/config/example.php",
                LARAVEL,
                "<?php return ['http_only' => false];",
                None,
            ),
            (
                "other-framework/config/session.php",
                OTHER,
                "<?php return ['http_only' => false];",
                None,
            ),
            (
                "dev-only/config/session.php",
                DEV_ONLY,
                "<?php return ['http_only' => false];",
                None,
            ),
            (
                "missing/config/session.php",
                "",
                "<?php return ['http_only' => false];",
                None,
            ),
        ];
        let workspace = tempfile::tempdir().unwrap();
        let mut paths = Vec::new();
        let mut expected = Vec::new();
        for (path, composer, source, line) in cases {
            let file = workspace.path().join(path);
            let config = file.parent().unwrap();
            std::fs::create_dir_all(config).unwrap();
            std::fs::write(&file, source).unwrap();
            if !composer.is_empty() {
                std::fs::write(config.parent().unwrap().join("composer.json"), composer).unwrap();
            }
            paths.push(path.to_owned());
            if let Some(line) = line {
                expected.push((path.to_owned(), line));
            }
        }
        let actual = run_framework_checks(workspace.path(), &paths)
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(SESSION_HTTP_ONLY.id))
            .map(|finding| (finding.location.path, finding.location.range.start_line))
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
    }
}
