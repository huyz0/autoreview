use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{ensure, Context};
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Location, LocationRange, Side};
use globset::{Glob, GlobSetBuilder};
use serde::Deserialize;
use serde_yaml::Value;

use super::artifact_policy::{read_snapshot_file, Rule};

pub const RULE_ID: &str = "openapi-backward-compatibility";

pub(super) const RULE: Rule = Rule {
    id: RULE_ID,
    category: "correctness",
    subcategory: "api.compatibility",
    tool: "oasdiff",
    title: "OpenAPI contract breaks existing clients",
    reference: "https://www.oasdiff.com/checks",
    enabled_by: "artifactChecks.openApiCompatibility",
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Change {
    id: String,
    text: String,
    level: u8,
    operation: Option<String>,
    path: Option<String>,
    base_source: Option<Source>,
    revision_source: Option<Source>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Source {
    file: String,
    line: Option<u32>,
    column: Option<u32>,
    end_line: Option<u32>,
    end_column: Option<u32>,
}

#[derive(Default)]
pub struct ContractComparison {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

pub fn compare_contract(
    base: &Path,
    head: &Path,
    base_path: &str,
    head_path: &str,
) -> anyhow::Result<ContractComparison> {
    ensure!(
        is_contract_path(base_path),
        "invalid OpenAPI root path: {base_path}"
    );
    ensure!(
        is_contract_path(head_path),
        "invalid OpenAPI root path: {head_path}"
    );
    let base_canonical = base.canonicalize()?;
    let head_canonical = head.canonicalize()?;
    let directory = base
        .parent()
        .filter(|parent| head.parent() == Some(*parent))
        .context("OpenAPI snapshots must share a parent directory")?;
    // Validate the entire reference closure before enabling relative files.
    validate_references(&base_canonical, Path::new(base_path))?;
    validate_references(&head_canonical, Path::new(head_path))?;

    let config = tempfile::Builder::new().suffix(".json").tempfile()?;
    std::fs::write(config.path(), "{}\n")?;
    let output = Command::new("oasdiff")
        .current_dir(directory)
        .args([
            "breaking",
            "--allow-external-refs=true",
            "--fetch=false",
            "--format",
            "json",
            "--config",
        ])
        .arg(config.path())
        .arg(base.strip_prefix(directory)?.join(base_path))
        .arg(head.strip_prefix(directory)?.join(head_path))
        .output()
        .context("cannot run oasdiff")?;
    ensure!(
        output.status.success(),
        "oasdiff failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let changes: Vec<Change> =
        serde_json::from_slice(&output.stdout).context("invalid oasdiff JSON")?;
    let mut result = ContractComparison::default();
    for change in changes {
        let level = change.level;
        let finding = change.finding(directory, &base_canonical, &head_canonical, head_path);
        match level {
            3 => result.findings.push(finding),
            2 => result.coverage.push(AnalysisCoverageIssue {
                analyzer: RULE.tool.into(),
                reason: "compatibility_uncertain".into(),
                scope: "file".into(),
                path: Some(finding.location.path),
                line: Some(finding.location.range.start_line),
                rule: Some(RULE_ID.into()),
                detail: finding.message,
            }),
            _ => anyhow::bail!("unexpected severity {level} in oasdiff breaking report"),
        }
    }
    Ok(result)
}

fn validate_references(root: &Path, document: &Path) -> anyhow::Result<()> {
    let mut seen = BTreeSet::new();
    let mut pending = vec![document.to_path_buf()];
    while let Some(path) = pending.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        let source = read_snapshot_file(root, &path)
            .with_context(|| format!("cannot read OpenAPI document {}", path.display()))?;
        let mut document: Value = serde_yaml::from_str(&source)
            .with_context(|| format!("cannot parse OpenAPI document {}", path.display()))?;
        document.apply_merge()?;
        if seen.len() == 1 {
            ensure!(
                document
                    .get("openapi")
                    .and_then(Value::as_str)
                    .is_some_and(|version| version.starts_with("3.")),
                "{} must be a root OpenAPI 3.x document",
                path.display()
            );
        }
        let mut values = vec![&document];
        while let Some(value) = values.pop() {
            match value {
                Value::Mapping(mapping) => {
                    for (key, value) in mapping {
                        let key = key.as_str().unwrap_or_default().to_ascii_lowercase();
                        if matches!(key.as_str(), "$ref" | "$dynamicref" | "$recursiveref") {
                            let reference = value
                                .as_str()
                                .context("OpenAPI reference must be a string")?;
                            if let Some(target) = local_reference(&path, reference)? {
                                pending.push(target);
                            }
                        } else if key == "$id" {
                            ensure!(
                                value
                                    .as_str()
                                    .is_some_and(|id| id.is_empty() || id.starts_with('#')),
                                "OpenAPI schema changes the reference base in {}",
                                path.display()
                            );
                        }
                        values.push(value);
                    }
                }
                Value::Sequence(sequence) => values.extend(sequence),
                Value::Tagged(tagged) => values.push(&tagged.value),
                _ => {}
            }
        }
    }
    Ok(())
}

fn local_reference(document: &Path, reference: &str) -> anyhow::Result<Option<PathBuf>> {
    let path = reference.split('#').next().unwrap_or_default();
    if path.is_empty() {
        return Ok(None);
    }
    // Pass only relative file paths whose spelling has the same meaning to
    // the OS and the OpenAPI loader. In particular, do not allow URI escapes.
    ensure!(
        !path.starts_with('/')
            && path
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric()
                    || matches!(byte, b'.' | b'_' | b'-' | b'/')),
        "unsupported OpenAPI reference {reference:?} in {}",
        document.display()
    );
    let mut resolved = document
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .to_path_buf();
    for component in Path::new(path).components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir if resolved.pop() => {}
            Component::Normal(part) if part != ".git" && !part.to_string_lossy().ends_with('.') => {
                resolved.push(part)
            }
            _ => anyhow::bail!(
                "OpenAPI reference {reference:?} leaves the checked files in {}",
                document.display()
            ),
        }
    }
    ensure!(
        resolved
            .components()
            .all(|part| !part.as_os_str().eq_ignore_ascii_case(".git")),
        "OpenAPI reference {reference:?} points to Git metadata"
    );
    Ok(Some(resolved))
}

pub fn contract_matcher(patterns: &[String]) -> anyhow::Result<globset::GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        builder.add(
            Glob::new(pattern).with_context(|| format!("invalid OpenAPI root glob {pattern}"))?,
        );
    }
    Ok(builder.build()?)
}

pub fn removed_contract(path: &str) -> AgentFinding {
    let mut finding = RULE.finding(
        path,
        LocationRange {
            start_line: 1,
            ..Default::default()
        },
        "",
        format!("The published OpenAPI contract {path} was removed."),
    );
    finding.location.side = Side::Old;
    finding
}

fn is_contract_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains([':', '\\'])
        && Path::new(path).components().all(
            |part| matches!(part, Component::Normal(name) if !name.eq_ignore_ascii_case(".git")),
        )
}

impl Change {
    fn finding(
        self,
        directory: &Path,
        base_root: &Path,
        head_root: &Path,
        root: &str,
    ) -> AgentFinding {
        let base = self
            .base_source
            .and_then(|source| source.location(directory, base_root, Side::Old));
        let revision = self
            .revision_source
            .and_then(|source| source.location(directory, head_root, Side::New));
        let endpoint = self
            .operation
            .zip(self.path)
            .map_or_else(String::new, |(method, path)| {
                format!("{} {path}: ", method.to_uppercase())
            });
        let mut finding = RULE.finding(
            root,
            LocationRange {
                start_line: 1,
                ..Default::default()
            },
            "",
            format!("{endpoint}{} [{}]", self.text, self.id),
        );
        if let Some(location) = revision {
            finding.location = location;
            finding.related_locations = base.map(|base| vec![base]);
        } else if let Some(location) = base {
            finding.location = location;
        }
        if let Some(meta) = &mut finding.meta {
            meta.insert("contractPath".into(), root.into());
        }
        finding
    }
}

impl Source {
    fn location(self, directory: &Path, root: &Path, side: Side) -> Option<Location> {
        let absolute = directory.join(self.file).canonicalize().ok()?;
        let path = absolute
            .strip_prefix(root)
            .ok()?
            .to_str()?
            .replace('\\', "/");
        Some(Location {
            path,
            range: LocationRange {
                start_line: self.line.unwrap_or(1).max(1),
                start_col: self.column,
                end_line: self.end_line,
                end_col: self.end_column,
            },
            snippet: String::new(),
            side,
        })
    }
}
