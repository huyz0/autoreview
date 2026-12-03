//! Local Semgrep Community Edition rules applied to the changed Git snapshot files.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};
use autoreview_schema::{
    AgentFinding, AnalysisCoverageIssue, FindingSource, FindingSourceKind, Location, LocationRange,
    Severity, Side,
};
use serde::Deserialize;
use serde_json::Value;

use super::process::wait_for_child;

const TOOL: &str = "semgrep";
const MAX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
const MAX_RESULT_BYTES: u64 = 32 * 1024 * 1024;
const TARGET_ARG_BUDGET: usize = 20_000;
const SCAN_TIMEOUT: Duration = Duration::from_secs(120);

pub struct LocalConfig {
    file: tempfile::NamedTempFile,
    rules: HashSet<String>,
}

#[derive(Deserialize)]
struct RuleFile {
    rules: Vec<RuleHeader>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RuleHeader {
    id: String,
    mode: Option<String>,
    message: Option<serde_yaml::Value>,
    languages: Option<serde_yaml::Value>,
    min_version: Option<String>,
    max_version: Option<String>,
}

impl LocalConfig {
    /// Pins one local configuration for the head and merge-base scans in a review.
    pub fn load(repo_root: &Path, path: &str) -> Result<Self> {
        let local = repo_root.join(path);
        ensure!(
            local.is_file(),
            "expected a local Semgrep YAML file at {path}"
        );
        let mut bytes = Vec::new();
        File::open(&local)?
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= MAX_CONFIG_BYTES,
            "Semgrep config exceeds the 16 MiB limit"
        );
        let RuleFile { rules } = serde_yaml::from_slice(&bytes)
            .map_err(|error| anyhow::anyhow!("invalid Semgrep rule file at {path}: {error}"))?;
        ensure!(!rules.is_empty(), "Semgrep configuration has no rules");
        let mut ids = HashSet::with_capacity(rules.len());
        for rule in rules {
            ensure!(
                ids.insert(rule.id.clone()),
                "duplicate Semgrep rule ID: {}",
                rule.id
            );
            // Leave version-gated and experimental rule validation to the installed engine.
            if rule.min_version.is_none()
                && rule.max_version.is_none()
                && matches!(rule.mode.as_deref(), None | Some("search" | "taint"))
            {
                ensure!(
                    rule.message
                        .as_ref()
                        .and_then(serde_yaml::Value::as_str)
                        .is_some(),
                    "Semgrep rule {} in {path} must declare a string message",
                    rule.id
                );
                ensure!(
                    rule.languages
                        .as_ref()
                        .and_then(serde_yaml::Value::as_sequence)
                        .is_some_and(|languages| !languages.is_empty()
                            && languages.iter().all(serde_yaml::Value::is_string)),
                    "Semgrep rule {} in {path} must declare a nonempty languages list",
                    rule.id
                );
            }
        }
        let mut file = tempfile::Builder::new()
            .prefix("autoreview-semgrep-")
            .suffix(".yaml")
            .tempfile()?;
        file.write_all(&bytes)?;
        Ok(Self { file, rules: ids })
    }

    pub fn scan(&self, snapshot: &Path, changed_files: &[String]) -> Result<Scan> {
        let root = snapshot.canonicalize()?;
        let mut result = Scan::default();
        let mut targets = BTreeSet::new();
        for raw_path in changed_files {
            let Some(path) = relative_path(Path::new(raw_path)) else {
                result.coverage.push(issue(
                    "invalid_target",
                    None,
                    None,
                    "Semgrep received an invalid review target.",
                ));
                continue;
            };
            let absolute = root.join(&path);
            match absolute.symlink_metadata() {
                // The same list of changed paths may include removals from this revision.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Ok(info)
                    if info.is_file()
                        && absolute.canonicalize().is_ok_and(|p| p.starts_with(&root)) =>
                {
                    targets.insert(path);
                }
                _ => result.coverage.push(issue(
                    "unreadable_target",
                    Some(path),
                    None,
                    "Semgrep could not read this target as a regular file in the review snapshot.",
                )),
            }
        }

        let targets: Vec<_> = targets.into_iter().collect();
        let mut remaining = targets.as_slice();
        while !remaining.is_empty() {
            let mut argument_cost = 0;
            // Count UTF-16 units conservatively for quoted Windows arguments.
            let count = remaining
                .iter()
                .take_while(|path| {
                    argument_cost += 2 * path.encode_utf16().count() + 5;
                    argument_cost <= TARGET_ARG_BUDGET
                })
                .count()
                .max(1);
            let (batch, rest) = remaining.split_at(count);
            remaining = rest;
            match self.scan_batch(&root, batch) {
                Ok(scan) => {
                    result.findings.extend(scan.findings);
                    result.coverage.extend(scan.coverage);
                }
                Err(error) => {
                    result.coverage.push(issue(
                        "tool_failed",
                        None,
                        None,
                        &format!("Semgrep scan failed: {error:#}"),
                    ));
                    break;
                }
            }
        }
        Ok(result)
    }

    fn scan_batch(&self, source: &Path, targets: &[String]) -> Result<Scan> {
        let mut stdout = tempfile::tempfile()?;
        let mut child = Command::new(TOOL)
            .current_dir(source)
            .args([
                "scan",
                "--oss-only",
                "--json",
                "--verbose",
                "--metrics=off",
                "--disable-version-check",
                "--no-rewrite-rule-ids",
                "--no-git-ignore",
                "--no-autofix",
                "--strict",
                "--config",
            ])
            .arg(self.file.path())
            .arg("--")
            .args(targets.iter().map(|path| format!("./{path}")))
            .env_remove("SEMGREP_APP_TOKEN")
            .stdin(Stdio::null())
            .stdout(stdout.try_clone()?)
            .stderr(Stdio::null())
            .spawn()
            .context("could not start semgrep on PATH")?;
        let status = wait_for_child(&mut child, Instant::now(), SCAN_TIMEOUT)
            .context("semgrep did not finish within the scan deadline")?;
        stdout.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        stdout.take(MAX_RESULT_BYTES + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= MAX_RESULT_BYTES,
            "semgrep JSON exceeds the 32 MiB limit"
        );
        let mut report = parse_scan(&bytes, source, targets, &self.rules).with_context(|| {
            format!("expected a valid Semgrep JSON report (process status {status})")
        })?;
        if !status.success() && report.coverage.is_empty() {
            report.coverage.push(issue(
                "tool_failed",
                None,
                None,
                &format!("Semgrep exited with {status}."),
            ));
        }
        Ok(report)
    }
}

#[derive(Default)]
pub struct Scan {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

#[derive(Deserialize)]
struct ScanResponse {
    results: Vec<Match>,
    errors: Vec<Value>,
    paths: ScanPaths,
    #[serde(default)]
    skipped_rules: Vec<Value>,
}

#[derive(Deserialize)]
struct ScanPaths {
    scanned: Vec<String>,
    #[serde(default)]
    skipped: Vec<SkippedFile>,
}

#[derive(Deserialize)]
struct SkippedFile {
    path: String,
    reason: String,
    rule_id: Option<String>,
}

#[derive(Deserialize)]
struct Match {
    check_id: String,
    path: String,
    start: Position,
    end: Position,
    extra: MatchFields,
}

#[derive(Deserialize)]
struct Position {
    line: u32,
    col: u32,
}

#[derive(Deserialize)]
struct MatchFields {
    message: String,
    severity: String,
    #[serde(default)]
    metadata: HashMap<String, Value>,
}

fn parse_scan(
    bytes: &[u8],
    source: &Path,
    targets: &[String],
    rules: &HashSet<String>,
) -> Result<Scan> {
    let response: ScanResponse = serde_json::from_slice(bytes)?;
    let target_set: HashSet<_> = targets.iter().map(String::as_str).collect();
    let target = |raw: &str| {
        let path = Path::new(raw);
        let name = if path.is_absolute() {
            relative_path(path.canonicalize().ok()?.strip_prefix(source).ok()?)?
        } else {
            relative_path(path)?
        };
        target_set.contains(name.as_str()).then_some(name)
    };
    let mut scan = Scan::default();
    let scanned: HashSet<_> = response
        .paths
        .scanned
        .iter()
        .filter_map(|path| target(path))
        .collect();
    for error in response.errors {
        let path = error.get("path").and_then(Value::as_str).and_then(target);
        let rule = error
            .get("rule_id")
            .and_then(Value::as_str)
            .filter(|id| rules.contains(*id));
        let error_type = error
            .get("type")
            .and_then(|kind| {
                kind.as_str()
                    .or_else(|| kind.get(0).and_then(Value::as_str))
            })
            .unwrap_or("scanner error");
        scan.coverage.push(issue(
            "scan_error",
            path,
            rule,
            &format!("Semgrep reported {error_type}."),
        ));
    }
    for rule in response.skipped_rules {
        let id = rule
            .get("rule_id")
            .and_then(Value::as_str)
            .filter(|id| rules.contains(*id));
        scan.coverage.push(issue(
            "skipped_rule",
            None,
            id,
            "Semgrep skipped a configured rule.",
        ));
    }
    for skipped in response.paths.skipped {
        let reason = skipped.reason.to_ascii_lowercase();
        if matches!(
            reason.as_str(),
            "always_skipped"
                | "semgrepignore_patterns_match"
                | "cli_include_flags_do_not_match"
                | "cli_exclude_flags_match"
                | "excluded_by_config"
                | "wrong_language"
                | "irrelevant_rule"
                | "gitignore_patterns_match"
                | "dotfile"
                | "binary"
                | "minified"
        ) {
            continue;
        }
        let path = target(&skipped.path);
        let rule = skipped.rule_id.as_deref().filter(|id| rules.contains(*id));
        scan.coverage.push(issue(
            "skipped_target",
            path,
            rule,
            &format!("Semgrep skipped a target ({reason})."),
        ));
    }

    let mut sources = HashMap::new();
    for finding in response.results {
        let Some(path) = target(&finding.path) else {
            scan.coverage.push(issue(
                "unexpected_result",
                None,
                None,
                "Semgrep returned a result outside the requested targets.",
            ));
            continue;
        };
        if !scanned.contains(&path)
            || !rules.contains(&finding.check_id)
            || finding.start.line == 0
            || finding.start.col == 0
            || finding.end.col == 0
            || (finding.end.line, finding.end.col) < (finding.start.line, finding.start.col)
        {
            scan.coverage.push(issue("unexpected_result", Some(path), None, "Semgrep returned a result with an unscanned path, unknown rule, or invalid source range."));
            continue;
        }
        let lines = sources.entry(path.clone()).or_insert_with(|| {
            std::fs::read_to_string(source.join(&path))
                .ok()
                .map(|text| text.lines().map(str::to_owned).collect::<Vec<_>>())
        });
        let snippet = lines
            .as_ref()
            .and_then(|lines| lines.get(finding.start.line as usize - 1))
            .map(|line| line.trim().chars().take(240).collect())
            .unwrap_or_default();
        scan.findings.push(finding.into_finding(path, snippet));
    }
    Ok(scan)
}

impl Match {
    fn into_finding(self, path: String, snippet: String) -> AgentFinding {
        let mut meta = self.extra.metadata;
        let category = meta
            .get("category")
            .and_then(Value::as_str)
            .filter(|category| matches!(*category, "security" | "performance" | "design"))
            .unwrap_or("correctness")
            .into();
        let severity = match self.extra.severity.as_str() {
            "CRITICAL" => Severity::Blocker,
            "ERROR" | "HIGH" => Severity::High,
            "LOW" => Severity::Low,
            "INFO" | "INVENTORY" | "EXPERIMENT" => Severity::Info,
            _ => Severity::Medium,
        };
        let confidence = match meta.get("confidence").and_then(Value::as_str) {
            Some("HIGH") => 0.95,
            Some("LOW") => 0.5,
            _ => 0.8,
        };
        meta.insert("semgrepRuleId".into(), Value::String(self.check_id.clone()));
        AgentFinding {
            source: FindingSource {
                kind: FindingSourceKind::Analyzer,
                tool: TOOL.into(),
                rule_id: Some(rule_id(&self.check_id)),
                aspect: None,
                backend: None,
            },
            category,
            severity,
            confidence,
            title: self.check_id,
            message: self.extra.message,
            location: Location {
                path,
                snippet,
                side: Side::New,
                range: LocationRange {
                    start_line: self.start.line,
                    start_col: Some(self.start.col),
                    end_line: Some(self.end.line),
                    end_col: Some(self.end.col),
                },
            },
            related_locations: None,
            suggestion: None,
            tags: None,
            meta: Some(meta),
            suggested_patch: None,
        }
    }
}

fn rule_id(id: &str) -> String {
    format!("semgrep.{id}")
}

pub(super) fn relative_path(path: &Path) -> Option<String> {
    let mut names = Vec::new();
    for element in path.components() {
        match element {
            Component::Normal(name) => names.push(name.to_str()?),
            Component::CurDir => {}
            _ => return None,
        }
    }
    (!names.is_empty()).then(|| names.join("/"))
}

fn issue(
    reason: &str,
    path: Option<String>,
    rule: Option<&str>,
    detail: &str,
) -> AnalysisCoverageIssue {
    let scope = if path.is_some() {
        "file"
    } else if rule.is_some() {
        "rule"
    } else {
        "analyzer"
    };
    AnalysisCoverageIssue {
        analyzer: TOOL.into(),
        reason: reason.into(),
        scope: scope.into(),
        path,
        line: None,
        rule: rule.map(rule_id),
        detail: detail.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn config_is_pinned_for_both_revisions_and_rejects_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.yaml");
        let initial =
            "rules:\n  - id: one\n    message: Inspect this call\n    languages: [python]\n";
        std::fs::write(&path, initial).unwrap();
        let config = LocalConfig::load(dir.path(), "rules.yaml").unwrap();
        std::fs::write(&path, format!("{initial}  - id: one\n")).unwrap();
        assert_eq!(
            std::fs::read_to_string(config.file.path()).unwrap(),
            initial
        );
        assert!(LocalConfig::load(dir.path(), "rules.yaml")
            .err()
            .unwrap()
            .to_string()
            .contains("duplicate"));
        assert!(LocalConfig::load(dir.path(), "p/default").is_err());
        assert!(config
            .scan(dir.path(), &["deleted.py".into()])
            .unwrap()
            .coverage
            .is_empty());
    }

    #[test]
    fn validates_reporting_fields_and_defers_version_specific_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.yaml");
        for (fields, expected) in [
            ("    languages: [python]\n", "must declare a string message"),
            (
                "    mode: taint\n    message: Review user input\n",
                "must declare a nonempty languages list",
            ),
            (
                "    message: Review user input\n    languages: python\n",
                "must declare a nonempty languages list",
            ),
        ] {
            std::fs::write(&path, format!("rules:\n  - id: policy\n{fields}")).unwrap();
            let error = LocalConfig::load(dir.path(), "rules.yaml")
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("policy in rules.yaml"), "{error}");
            assert!(error.contains(expected), "{error}");
        }
        for fields in [
            "    mode: extract\n    languages: [python]\n",
            "    mode: join\n    message: Inspect joined results\n",
            "    min-version: '99.0.0'\n",
            "    max-version: '0.32.0'\n",
            "    message: ''\n    languages: [py]\n",
        ] {
            std::fs::write(&path, format!("rules:\n  - id: policy\n{fields}")).unwrap();
            assert!(
                LocalConfig::load(dir.path(), "rules.yaml").is_ok(),
                "{fields}"
            );
        }
    }

    #[test]
    fn keeps_findings_and_reports_partial_coverage() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("file.py"), "def example():\n    use()\n").unwrap();
        let match_result = json!({
            "check_id": "example", "path": "./file.py",
            "start": {"line": 2, "col": 5}, "end": {"line": 2, "col": 10},
            "extra": {"message": "Check this call", "severity": "ERROR", "lines": "requires login",
                "metadata": {"category": "security", "confidence": "LOW", "cwe": ["CWE-295"]}},
        });
        let mut outside = match_result.clone();
        outside["path"] = json!("elsewhere.py");
        let report = json!({
            "results": [match_result, outside],
            "errors": [{"type": ["Timeout", {}], "path": "./file.py", "rule_id": "example"}],
            "paths": {"scanned": ["file.py"], "skipped": [
                {"path": "./long.py", "reason": "exceeded_size_limit"},
                {"path": "ignore.py", "reason": "semgrepignore_patterns_match"}
            ]},
            "skipped_rules": [{"rule_id": "example"}],
        });
        let result = parse_scan(
            report.to_string().as_bytes(),
            &root,
            &["file.py".into(), "long.py".into(), "ignore.py".into()],
            &HashSet::from(["example".into()]),
        )
        .unwrap();
        let [finding] = result.findings.as_slice() else {
            panic!("expected exactly one finding")
        };
        assert_eq!(finding.source.rule_id.as_deref(), Some("semgrep.example"));
        assert_eq!(finding.category, "security");
        assert_eq!(finding.confidence, 0.5);
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(finding.location.range.start_col, Some(5));
        assert_eq!(finding.location.snippet, "use()");
        assert_eq!(finding.meta.as_ref().unwrap()["cwe"], json!(["CWE-295"]));
        assert_eq!(
            result
                .coverage
                .iter()
                .map(|issue| issue.reason.as_str())
                .collect::<Vec<_>>(),
            [
                "scan_error",
                "skipped_rule",
                "skipped_target",
                "unexpected_result"
            ]
        );
        assert_eq!(result.coverage[0].rule.as_deref(), Some("semgrep.example"));
        assert_eq!(result.coverage[0].detail, "Semgrep reported Timeout.");
        assert_eq!(result.coverage[2].path.as_deref(), Some("long.py"));
        assert!(parse_scan(b"{}", &root, &[], &HashSet::new()).is_err());
    }
}
