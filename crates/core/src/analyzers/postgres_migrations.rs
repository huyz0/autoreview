mod sql;

use std::collections::BTreeSet;
use std::path::{Component, Path};

use autoreview_schema::{AgentFinding, Location, LocationRange, Side};
use globset::{Glob, GlobSetBuilder};

use super::artifact_policy::{read_snapshot_file, source_lines, Rule};

pub(super) const RULE: Rule = Rule {
    id: "postgres-concurrent-index-in-transaction",
    category: "correctness",
    subcategory: "deployment.migrations",
    tool: "autoreview-postgres-migrations",
    title: "Concurrent PostgreSQL index creation inside a transaction",
    reference:
        "https://www.postgresql.org/docs/16/sql-createindex.html#SQL-CREATEINDEX-CONCURRENTLY",
    enabled_by: "artifactChecks.transactionalPostgresMigrations",
};

pub(super) const REQUIRED_COLUMN: Rule = Rule {
    id: "postgres-required-column-without-default",
    category: "correctness",
    subcategory: "deployment.migrations",
    tool: "autoreview-postgres-required-columns",
    title: "PostgreSQL migration adds a required column without a default",
    reference: "https://squawkhq.com/docs/adding-required-field",
    enabled_by: "artifactChecks.postgresRequiredColumns",
};

pub fn run_postgres_required_column_policy(
    base_root: &Path,
    head_root: &Path,
    changed: &[String],
    config: &autoreview_schema::artifact_config::PostgresRequiredColumns,
) -> anyhow::Result<Vec<AgentFinding>> {
    use anyhow::{ensure, Context};
    use sql::required_columns::{existing_tables, required_additions};

    let mut builder = GlobSetBuilder::new();
    for pattern in &config.migrations {
        builder.add(Glob::new(pattern)?);
    }
    let matches = builder.build()?;
    let migrations: BTreeSet<_> = changed
        .iter()
        .map(String::as_str)
        .filter(|path| *path != config.schema && path.ends_with(".sql") && matches.is_match(path))
        .collect();
    if migrations.is_empty() {
        return Ok(Vec::new());
    }
    let schema = Path::new(&config.schema);
    ensure!(
        schema
            .extension()
            .is_some_and(|extension| extension == "sql")
            && schema
                .components()
                .all(|component| matches!(component, Component::Normal(_))),
        "PostgreSQL schema must be a repository-relative SQL file"
    );
    let base = base_root.canonicalize()?;
    let head = head_root.canonicalize()?;
    let baseline = read_snapshot_file(&base, schema)
        .with_context(|| format!("cannot read {} at the merge base", config.schema))?;
    let mut tables = existing_tables(&baseline);
    let mut findings = Vec::new();
    for path in migrations {
        if !head.join(path).exists() {
            continue;
        }
        let source = read_snapshot_file(&head, Path::new(path))
            .with_context(|| format!("cannot read migration {path}"))?;
        for addition in required_additions(&source, &mut tables) {
            let mut finding = REQUIRED_COLUMN.finding(path, source_lines(&source, &addition.column),
                &source[addition.column], "This table already exists. Adding a NOT NULL column without a default can fail on existing rows. Add a nullable column and backfill it before enforcing NOT NULL, or supply a compatible default.".into());
            finding.related_locations = Some(vec![Location {
                path: config.schema.clone(),
                range: source_lines(&baseline, &addition.prior_table),
                snippet: baseline[addition.prior_table].into(),
                side: Side::Old,
            }]);
            findings.push(finding);
        }
    }
    Ok(findings)
}

pub fn run_postgres_migration_policy(
    root: &Path,
    changed: &[String],
    patterns: &[String],
) -> anyhow::Result<Vec<AgentFinding>> {
    if patterns.is_empty() {
        return Ok(Vec::new());
    }
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        builder.add(Glob::new(pattern)?);
    }
    let matches = builder.build()?;
    let root = root.canonicalize()?;
    let migrations: BTreeSet<_> = changed
        .iter()
        .map(String::as_str)
        .map(|path| {
            if path.ends_with(".sql.conf") {
                path.strip_suffix(".conf").unwrap_or(path)
            } else {
                path
            }
        })
        .filter(|path| path.ends_with(".sql") && matches.is_match(path))
        .collect();
    let mut findings = Vec::new();
    for path in migrations {
        let sidecar = format!("{path}.conf");
        let setting = read_snapshot_file(&root, Path::new(&sidecar))
            .as_deref()
            .and_then(transaction_setting);
        if setting.is_some_and(|(transactional, _)| !transactional) {
            continue;
        }
        let Some(source) = read_snapshot_file(&root, Path::new(path)) else {
            continue;
        };
        for range in sql::concurrent_indexes(&source) {
            let mut finding = RULE.finding(
                path,
                source_lines(&source, &range),
                &source[range],
                "Run CREATE INDEX CONCURRENTLY outside the migration transaction.".into(),
            );
            if let Some((_, config_line)) = setting {
                finding.related_locations = Some(vec![Location {
                    path: sidecar.clone(),
                    range: LocationRange {
                        start_line: config_line,
                        ..Default::default()
                    },
                    snippet: "executeInTransaction=true".into(),
                    side: Side::New,
                }]);
            }
            findings.push(finding);
        }
    }
    Ok(findings)
}

fn transaction_setting(source: &str) -> Option<(bool, u32)> {
    source
        .lines()
        .enumerate()
        .filter_map(|(line, content)| {
            let (key, value) = content.trim().split_once(['=', ':'])?;
            if key.trim() != "executeInTransaction" {
                return None;
            }
            match value.trim() {
                "true" => Some((true, line as u32 + 1)),
                "false" => Some((false, line as u32 + 1)),
                _ => None,
            }
        })
        .last()
}
