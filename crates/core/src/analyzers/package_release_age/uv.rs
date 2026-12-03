use std::{
    collections::BTreeSet,
    path::{Component, Path},
};

use autoreview_schema::{AgentFinding, LocationRange};
use jiff::{Span, SpanRelativeTo};
use toml_edit::Document;

use super::{read_snapshot_file, source_lines, Rule};

const PYPROJECT: &str = "pyproject.toml";
const CONFIG: &str = "uv.toml";
const KEY: &str = "exclude-newer";

pub(super) const RULE: Rule = Rule {
    id: "uv-project-dependency-cooldown-policy",
    category: "security",
    subcategory: "supply-chain.dependency-resolution",
    tool: "autoreview-uv",
    title: "uv project configuration lacks a seven-day dependency cooldown",
    reference: "https://docs.astral.sh/uv/concepts/resolution/#dependency-cooldowns",
    enabled_by: "A changed project uv.toml or pyproject.toml with uv configuration",
};

pub(super) fn changed_projects(changed: &[String]) -> BTreeSet<&Path> {
    changed
        .iter()
        .map(Path::new)
        .filter(|path| {
            path.components()
                .all(|component| matches!(component, Component::Normal(_)))
                && matches!(
                    path.file_name().and_then(|name| name.to_str()),
                    Some(PYPROJECT | CONFIG)
                )
        })
        .filter_map(Path::parent)
        .collect()
}

pub(super) fn inspect(root: &Path, directory: &Path) -> Option<AgentFinding> {
    let standalone = directory.join(CONFIG);
    let (path, standalone) = match root.join(&standalone).symlink_metadata() {
        Ok(_) => (standalone, true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            (directory.join(PYPROJECT), false)
        }
        Err(_) => return None,
    };
    let source = read_snapshot_file(root, &path)?;
    let document = Document::parse(source.as_str()).ok()?;
    let (table, uv_span) = if standalone {
        (document.as_item().as_table_like()?, None)
    } else {
        let uv = document.get("tool")?.as_table_like()?.get("uv")?;
        (uv.as_table_like()?, uv.span())
    };
    let (range, snippet) = if let Some(value) = table.get(KEY) {
        if value.as_str().is_some_and(has_week_cooldown) {
            return None;
        }
        let start = table.key(KEY)?.span()?.start;
        (source_lines(&source, &(start..start)), KEY)
    } else if let Some(span) = uv_span {
        (
            source_lines(&source, &(span.start..span.start)),
            "uv configuration",
        )
    } else {
        (
            LocationRange {
                start_line: 1,
                end_line: Some(1),
                ..Default::default()
            },
            "uv configuration",
        )
    };
    let repo_path = path
        .components()
        .map(|component| component.as_os_str().to_str())
        .collect::<Option<Vec<_>>>()?
        .join("/");
    Some(RULE.finding(
        &repo_path,
        range,
        snippet,
        "Set a project-wide relative cooldown, such as exclude-newer = \"7 days\", to delay resolution of newly uploaded distributions.".into(),
    ))
}

// uv uses Jiff spans and subtracts their magnitude in UTC.
fn has_week_cooldown(value: &str) -> bool {
    let Ok(span) = value.parse::<Span>() else {
        return false;
    };
    span.get_months() == 0
        && span.get_years() == 0
        && span
            .abs()
            .compare((Span::new().days(7), SpanRelativeTo::days_are_24_hours()))
            .is_ok_and(|order| order.is_ge())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_upstream_durations_using_uvs_documented_fixed_units() {
        for (value, clean) in [
            ("3 days", false),
            ("banana", false),
            ("2025-01-15T00:00:00Z", false),
            ("2025-01-15", false),
            ("6 days", false),
            ("23 hours", false),
            ("P3D", false),
            ("7 days", true),
            ("1 week", true),
            ("2 weeks", true),
            ("P1W", true),
            ("2 weeks 3 days", true),
            ("1 month", false),
            ("1 year", false),
            ("P1Y", false),
            ("P1M", false),
            ("PT168H", true),
            ("P6DT23H59M59S", false),
            ("-7 days", true),
            ("", false),
        ] {
            assert_eq!(has_week_cooldown(value), clean, "{value}");
        }
    }

    #[test]
    fn selects_project_configuration_and_ignores_unrelated_sections() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let path = Path::new("");
        let write = |name, source| std::fs::write(root.join(name), source).unwrap();
        write(PYPROJECT, "[project]\nname = \"example\"\n");
        assert!(inspect(&root, path).is_none());

        write(
            PYPROJECT,
            "[project]\nname = \"example\"\n\n[tool.uv]\ndev-dependencies = [\"pytest\"]\n",
        );
        let finding = inspect(&root, path).unwrap();
        assert_eq!(finding.location.path, PYPROJECT);
        assert_eq!(finding.location.range.start_line, 4);

        write(PYPROJECT, "[tool.uv]\nexclude-newer = \"7 days\"\n");
        assert!(inspect(&root, path).is_none());

        write(
            CONFIG,
            "# local resolution configuration\nexclude-newer = false\n",
        );
        let finding = inspect(&root, path).unwrap();
        assert_eq!(finding.location.path, CONFIG);
        assert_eq!(finding.location.range.start_line, 2);

        write(CONFIG, "exclude-newer = \"PT168H\"\n");
        write(PYPROJECT, "[tool.uv]\nexclude-newer = \"6 days\"\n");
        assert!(inspect(&root, path).is_none());

        write(CONFIG, "");
        assert!(inspect(&root, path).is_some());
    }
}
