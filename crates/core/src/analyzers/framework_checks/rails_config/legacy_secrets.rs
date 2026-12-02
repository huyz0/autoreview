use std::path::Path;

use autoreview_schema::{AgentFinding, Location, LocationRange, Side};

use super::Rule;
use crate::analyzers::{
    artifact_policy::read_snapshot_file, marked_yaml::document,
    sensitive_excerpts::SensitiveExcerpts,
};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "rails-legacy-secrets-yaml-literal",
    category: "security",
    subcategories: &["secrets.hardcoded-credentials"],
    title: "Legacy Rails secrets.yml declares a plaintext production secret_key_base",
    message: "Remove the plaintext value. If it was used, rotate it and use Rails credentials or runtime secrets.",
    reference: "https://guides.rubyonrails.org/4_1_release_notes.html#config-secrets-yml",
};

pub(in crate::analyzers::framework_checks) fn run(
    root: &Path,
    paths: &[String],
    sensitive: &mut SensitiveExcerpts,
) -> Vec<AgentFinding> {
    let mut files = paths
        .iter()
        .filter(|path| Path::new(path).ends_with("config/secrets.yml"))
        .peekable();
    if files.peek().is_none() {
        return Vec::new();
    }
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    files
        .filter_map(|path| {
            let source = read_snapshot_file(&root, Path::new(path))?;
            inspect(path, &source, sensitive)
        })
        .collect()
}

fn inspect(path: &str, source: &str, sensitive: &mut SensitiveExcerpts) -> Option<AgentFinding> {
    if !source.contains("secret_key_base") {
        return None;
    }
    let config = document(source)?;
    if !config.has_unique_direct_fields() {
        return None;
    }
    let (environment, production) = config.field("production")?;
    if environment.is_tagged() || !production.has_unique_direct_fields() {
        return None;
    }
    let (key, value) = production.field("secret_key_base")?;
    if key.is_tagged()
        || value.is_tagged()
        || !(value.is_plain_scalar() || value.is_quoted_scalar())
        || value.boolean().is_some()
        || value.line != key.line
    {
        return None;
    }
    let literal = value.string_text()?.trim();
    if literal.is_empty()
        || literal.contains(['\r', '\n'])
        || ["<%", "${", "{{"]
            .iter()
            .any(|marker| literal.contains(marker))
    {
        return None;
    }
    // Block or continued string scalars do not share their full value with the
    // declaration line. Limit this rule to an ordinary one-line declaration.
    let line = source
        .lines()
        .nth(usize::try_from(value.line.checked_sub(1)?).ok()?)?;
    if !line.contains(literal) {
        return None;
    }
    let range = LocationRange {
        start_line: key.line,
        end_line: Some(key.line),
        ..LocationRange::default()
    };
    sensitive.add(path, range.clone());
    Some(RULE.finding(
        Location {
            path: path.into(),
            range,
            snippet: "Production secret_key_base declaration".into(),
            side: Side::New,
        },
        Vec::new(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_a_direct_production_secret_and_registers_its_line() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let path = "app/config/secrets.yml";
        std::fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
        for (source, expected) in [
            (
                "production:\n  secret_key_base: 'fixture-canary-legacy'\n",
                true,
            ),
            (
                "production:\n  secret_key_base: fixture-canary-legacy\n",
                true,
            ),
            (
                "development:\n  secret_key_base: fixture-canary-legacy\n",
                false,
            ),
            (
                "production:\n  secret_key_base: <%= ENV.fetch('SECRET_KEY_BASE') %>\n",
                false,
            ),
            ("production:\n  secret_key_base: 123456\n", false),
            ("production:\n  secret_key_base: false\n", false),
            (
                "production:\n  secret_key_base: >\n    fixture-canary-legacy\n",
                false,
            ),
            (
                "production:\n  secret_key_base: one\n  secret_key_base: two\n",
                false,
            ),
        ] {
            std::fs::write(root.join(path), source).unwrap();
            let mut sensitive = SensitiveExcerpts::default();
            let hits = run(root, &[path.into()], &mut sensitive);
            assert_eq!(hits.len(), usize::from(expected));
            if let Some(hit) = hits.first() {
                assert_eq!(hit.location.range.start_line, 2);
                let mut neighboring = hit.clone();
                neighboring.location.snippet = "fixture-canary-legacy".into();
                sensitive.redact(std::slice::from_mut(&mut neighboring));
                assert!(!neighboring.location.snippet.contains("fixture-canary"));
            }
        }
    }
}
