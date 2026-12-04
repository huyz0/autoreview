mod debug;

pub(super) use debug::{inspect as inspect_debug_routes, RULE as DEBUG_ROUTE};

use std::path::Path;

use autoreview_schema::{artifact_config::LaravelSessionCookieScope, AnalysisCoverageIssue};
use globset::GlobSet;
use tree_sitter::Node;

use super::super::artifact_policy::{compile_policy_paths, read_snapshot_file};
use super::php_calls::expression;
use super::{children, location, text, AgentFinding, Rule};

pub(super) const SESSION_HTTP_ONLY: Rule = Rule {
    id: "php-laravel-session-cookie-disables-http-only",
    category: "security",
    subcategories: &["web.cookie-security"],
    title: "Laravel session configuration disables HttpOnly",
    message: "The session configuration explicitly sets http_only to false, which allows browser scripts to read the session cookie when this setting is active. Set http_only to true unless script access is required.",
    reference: "https://github.com/laravel/framework/blob/13.x/config/session.php",
};

pub(super) const SAME_SITE_INCOMPATIBLE: Rule = Rule {
    id: "php-laravel-session-cookie-incompatible-same-site",
    title: "Laravel session cookie declares an incompatible SameSite setting",
    message: "Choose a supported SameSite value. Use Secure for SameSite=None cookies.",
    reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie",
    ..SESSION_HTTP_ONLY
};

pub(super) const SECURE_POLICY: Rule = Rule {
    id: "php-laravel-session-cookie-secure-policy",
    title: "Laravel session cookie disables Secure in a configured HTTPS scope",
    message: "Leave Secure enabled for cookies in this HTTPS application.",
    ..SESSION_HTTP_ONLY
};

pub(super) const DOMAIN_POLICY: Rule = Rule {
    id: "php-laravel-session-cookie-host-only-policy",
    title: "Laravel session cookie declares a domain in a configured host-only scope",
    message: "Omit the Domain attribute to keep this session cookie host-only.",
    ..SESSION_HTTP_ONLY
};

pub(super) const SAME_SITE_POLICY: Rule = Rule {
    id: "php-laravel-session-cookie-same-site-policy",
    title: "Laravel session cookie lacks the required Lax or Strict SameSite setting",
    message: "Use SameSite=Lax or SameSite=Strict as required for this session cookie.",
    ..SESSION_HTTP_ONLY
};

pub(super) const LIFETIME_POLICY: Rule = Rule {
    id: "php-laravel-session-cookie-lifetime-policy",
    title: "Laravel persistent session cookie exceeds the configured lifetime",
    message: "Reduce the persistent cookie lifetime to the application's configured limit.",
    ..SESSION_HTTP_ONLY
};

pub(super) const POLICY_SETTING: &str = "artifactChecks.laravelSessionCookies";

pub(super) fn is_policy(id: &str) -> bool {
    [
        &SECURE_POLICY,
        &DOMAIN_POLICY,
        &SAME_SITE_POLICY,
        &LIFETIME_POLICY,
    ]
    .iter()
    .any(|rule| rule.id == id)
}

pub(super) struct Policy<'a>(Vec<(GlobSet, &'a LaravelSessionCookieScope)>);

impl<'a> Policy<'a> {
    pub(super) fn compile(
        configured: &'a [LaravelSessionCookieScope],
        coverage: &mut Vec<AnalysisCoverageIssue>,
    ) -> Self {
        let scopes = configured
            .iter()
            .filter_map(|scope| match compile_policy_paths(&scope.paths) {
                Ok(paths) => Some((paths, scope)),
                Err(error) => {
                    for rule in [
                        scope.require_secure.then_some(&SECURE_POLICY),
                        scope.host_only.then_some(&DOMAIN_POLICY),
                        scope
                            .require_same_site_lax_or_strict
                            .then_some(&SAME_SITE_POLICY),
                        scope
                            .max_persistent_cookie_minutes
                            .map(|_| &LIFETIME_POLICY),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        coverage.push(AnalysisCoverageIssue {
                            analyzer: "autoreview-frameworks".into(),
                            reason: "invalid_policy_glob".into(),
                            scope: "rule".into(),
                            path: Some(".autoreview/config.yaml".into()),
                            line: None,
                            rule: Some(rule.id.into()),
                            detail: format!(
                                "{POLICY_SETTING} contains an invalid path glob ({error})."
                            ),
                        });
                    }
                    None
                }
            })
            .collect();
        Self(scopes)
    }
}

pub(super) fn inspect(
    root: &Path,
    path: &str,
    source: &str,
    program: Node<'_>,
    policy: &Policy<'_>,
) -> Vec<AgentFinding> {
    let Some((array, modern)) = session_configuration(root, path, source, program) else {
        return Vec::new();
    };
    let options = SessionOptions {
        array,
        source,
        modern,
    };
    let mut findings = Vec::new();
    if let Some((entry, _)) = options
        .present("http_only")
        .filter(|(_, value)| literal_false(*value, source))
    {
        findings.push(SESSION_HTTP_ONLY.finding(location(path, entry, source), Vec::new()));
    }
    if !modern {
        return findings;
    }
    let secure = options
        .present("secure")
        .filter(|(_, value)| literal_false(*value, source));
    let same_site = options.get("same_site");
    if let Some((entry, value)) = same_site.flatten() {
        if let Some(value) =
            literal_string(value, source, 8).map(|value| value.to_ascii_lowercase())
        {
            let issue = match value.as_str() {
                "" | "lax" | "strict" => None,
                "none" if secure.is_some() => Some("SameSite=None requires Secure. Enable Secure or choose a SameSite value compatible with this deployment."),
                "none" => None,
                _ => Some("Use Lax, Strict, None, or null for the Laravel session cookie's SameSite option."),
            };
            if let Some(message) = issue {
                let mut finding =
                    SAME_SITE_INCOMPATIBLE.finding(location(path, entry, source), Vec::new());
                finding.message = message.into();
                findings.push(finding);
            }
        }
    }
    let scopes: Vec<_> = policy
        .0
        .iter()
        .filter(|(paths, _)| paths.is_match(path))
        .map(|(_, scope)| *scope)
        .collect();
    if scopes.is_empty() {
        return findings;
    }
    if let Some((entry, _)) = secure.filter(|_| scopes.iter().any(|scope| scope.require_secure)) {
        findings.push(SECURE_POLICY.finding(location(path, entry, source), Vec::new()));
    }
    if scopes.iter().any(|scope| scope.host_only) {
        if let Some((entry, _)) = options.present("domain").filter(|(_, value)| {
            literal_string(*value, source, 8).is_some_and(|domain| !domain.is_empty())
        }) {
            findings.push(DOMAIN_POLICY.finding(location(path, entry, source), Vec::new()));
        }
    }
    if scopes
        .iter()
        .any(|scope| scope.require_same_site_lax_or_strict)
    {
        let site = match same_site {
            Some(None) => Some(array),
            Some(Some((entry, value)))
                if value.kind() == "null"
                    || literal_string(value, source, 8).is_some_and(|value| {
                        matches!(value.to_ascii_lowercase().as_str(), "" | "none")
                    }) =>
            {
                Some(entry)
            }
            _ => None,
        };
        if let Some(site) = site {
            findings.push(SAME_SITE_POLICY.finding(location(path, site, source), Vec::new()));
        }
    }
    if let Some(limit) = scopes
        .iter()
        .filter_map(|scope| scope.max_persistent_cookie_minutes)
        .min()
    {
        if let Some((site, minutes)) =
            durable_lifetime(&options).filter(|(_, minutes)| *minutes > limit.get())
        {
            let mut finding = LIFETIME_POLICY.finding(location(path, site, source), Vec::new());
            finding.message = format!(
                "The persistent cookie lifetime is {minutes} minutes. Reduce it to the configured maximum of {limit} minutes."
            );
            findings.push(finding);
        }
    }
    findings
}

fn session_configuration<'tree>(
    root: &Path,
    path: &str,
    source: &str,
    program: Node<'tree>,
) -> Option<(Node<'tree>, bool)> {
    let file = Path::new(path);
    let directory = file.parent()?;
    if file.file_name()?.to_str()? != "session.php" || directory.file_name()?.to_str()? != "config"
    {
        return None;
    }

    let array = returned_array(program, source)?;
    let composer_path = directory.parent()?.join("composer.json");
    let manifest = read_snapshot_file(&root.canonicalize().ok()?, &composer_path)?;
    let manifest: serde_json::Value = serde_json::from_str(&manifest).ok()?;
    let dependency = manifest
        .get("require")?
        .get("laravel/framework")?
        .as_str()?;
    let dependency = dependency.trim();
    if dependency.is_empty() {
        return None;
    }
    let mut version = dependency.trim_start_matches(['^', '~', '=']).split('.');
    let modern = version
        .next()
        .and_then(|major| major.parse::<u8>().ok())
        .is_some_and(|major| (10..=13).contains(&major))
        && version.all(|part| {
            !part.is_empty() && (part == "*" || part.bytes().all(|byte| byte.is_ascii_digit()))
        });
    Some((array, modern))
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

struct SessionOptions<'tree, 'source> {
    array: Node<'tree>,
    source: &'source str,
    modern: bool,
}

impl<'tree> SessionOptions<'tree, '_> {
    fn get(&self, key: &str) -> Option<Option<(Node<'tree>, Node<'tree>)>> {
        effective_entry(
            self.array,
            &|name| name == key,
            self.source,
            self.modern,
            12,
        )
    }

    fn present(&self, key: &str) -> Option<(Node<'tree>, Node<'tree>)> {
        self.get(key).flatten()
    }
}

fn durable_lifetime<'tree>(options: &SessionOptions<'tree, '_>) -> Option<(Node<'tree>, u32)> {
    if let Some((_, value)) = options.get("expire_on_close")? {
        if value.kind() != "null" && !literal_false(value, options.source) {
            return None;
        }
    }
    let (site, value) = options.present("lifetime")?;
    let raw = text(value, options.source);
    if value.kind() != "integer" || (raw.len() > 1 && raw.starts_with('0')) {
        return None;
    }
    Some((site, raw.parse().ok()?))
}

pub(super) fn effective_entry<'tree>(
    array: Node<'tree>,
    matches_key: &impl Fn(&str) -> bool,
    source: &str,
    allow_unpack: bool,
    fuel: usize,
) -> Option<Option<(Node<'tree>, Node<'tree>)>> {
    // PHP uses the last assignment to a key. An unknown later key or spread could override it.
    let fuel = fuel.checked_sub(1)?;
    for item in children(array).rev().filter(|node| !node.is_extra()) {
        if item.kind() != "array_element_initializer" {
            return None;
        }
        let mut parts = children(item).filter(|node| !node.is_extra());
        let key = parts.next()?;
        let Some(value) = parts.next() else {
            if key.kind() == "variadic_unpacking" {
                if !allow_unpack {
                    return None;
                }
                let literal = expression(children(key).find(|node| !node.is_extra())?)?;
                if literal.kind() != "array_creation_expression" {
                    return None;
                }
                if let Some(setting) =
                    effective_entry(literal, matches_key, source, allow_unpack, fuel)?
                {
                    return Some(Some(setting));
                }
            }
            continue;
        };
        let key = expression(key)?;
        if matches!(key.kind(), "integer" | "float" | "boolean" | "null") {
            continue;
        }
        if !matches_key(&literal_string(key, source, 8)?) {
            continue;
        }
        return Some(Some((item, expression(value)?)));
    }
    Some(None)
}

pub(super) fn literal_false(value: Node<'_>, source: &str) -> bool {
    value.kind() == "boolean" && text(value, source).eq_ignore_ascii_case("false")
}

pub(super) fn literal_string(node: Node<'_>, source: &str, fuel: usize) -> Option<String> {
    let fuel = fuel.checked_sub(1)?;
    let node = expression(node)?;
    if node.kind() != "binary_expression"
        || text(node.child_by_field_name("operator")?, source) != "."
    {
        return Some(plain_string(node, source)?.to_owned());
    }
    let mut value = literal_string(node.child_by_field_name("left")?, source, fuel)?;
    let right = literal_string(node.child_by_field_name("right")?, source, fuel)?;
    if value.len().saturating_add(right.len()) > 1024 {
        return None;
    }
    value.push_str(&right);
    Some(value)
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
