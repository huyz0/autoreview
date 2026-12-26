//! Local credential-signature checks against the files in a review snapshot.

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::{ensure, Context, Result};
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, LocationRange, Severity};
use serde::Deserialize;

use super::{
    artifact_policy::Rule, process::wait_for_child, semgrep::relative_path,
    sensitive_excerpts::SensitiveExcerpts,
};

const TOOL: &str = "gitleaks";
pub const RULE_ID: &str = "gitleaks-detected-credential";
const FOUND_EXIT_CODE: i32 = 7;
const TIMEOUT: Duration = Duration::from_secs(120);
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_STAGE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_REPORT_BYTES: u64 = 8 * 1024 * 1024;

// This template only emits the minimum fields used by the review. The tool's
// standard report can include surrounding match text in addition to the secret.
const REPORT_TEMPLATE: &str = r#"[{{range $i, $f := .}}{{if $i}},{{end}}{{toJson (dict "file" $f.File "rule" $f.RuleID "start_line" $f.StartLine "end_line" $f.EndLine "start_column" $f.StartColumn "end_column" $f.EndColumn)}}{{end}}]"#;

pub(super) const RULE: Rule = Rule {
    id: RULE_ID,
    category: "security",
    subcategory: "build.secret-handling",
    tool: TOOL,
    title: "Potential hardcoded credential detected by Gitleaks",
    reference: "https://github.com/gitleaks/gitleaks",
    enabled_by: "artifactChecks.gitleaks",
};

#[derive(Default)]
pub struct Review {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
    sensitive: SensitiveExcerpts,
}

impl Review {
    pub fn redact_excerpts(&self, findings: &mut [AgentFinding]) {
        self.sensitive.redact_details(findings);
    }

    /// Whether credential data stands in lines `first` to `last` of `path`.
    pub fn covers_credential(&self, path: &str, first: u32, last: u32) -> bool {
        self.sensitive.covers(path, first, last)
    }
}

#[derive(Deserialize)]
struct Detection {
    file: String,
    rule: String,
    start_line: u32,
    end_line: u32,
    start_column: u32,
    end_column: u32,
}

pub fn run(repo: &Path, snapshot: &Path, paths: &[String]) -> Result<Review> {
    if paths.is_empty() {
        return Ok(Review::default());
    }
    let root = snapshot
        .canonicalize()
        .context("could not open the review snapshot")?;
    let repo = repo
        .canonicalize()
        .context("could not open the review repository")?;
    let temp = tempfile::Builder::new()
        .prefix("autoreview-gitleaks-")
        .tempdir()?;
    let stage = temp.path().join("files");
    fs::create_dir(&stage)?;
    let mut review = Review::default();
    let files = stage_files(&root, &stage, paths, &mut review.coverage)?;
    if files.is_empty() {
        return Ok(review);
    }
    let binary = find_binary(&repo, &root)
        .context("install Gitleaks on PATH outside the reviewed repository")?;
    let config = temp.path().join("scanner.toml");
    fs::write(&config, "[extend]\nuseDefault = true\n")?;
    let template = temp.path().join("report.tmpl");
    fs::write(&template, REPORT_TEMPLATE)?;
    let ignored = temp.path().join(".gitleaksignore");
    fs::write(&ignored, "")?;
    let report = temp.path().join("locations.json");
    let mut command = Command::new(binary);
    command.env_clear();
    if let Some(system_root) = env::var_os("SystemRoot") {
        command.env("SystemRoot", system_root);
    }
    let mut child = command
        .current_dir(&stage)
        .args([
            "dir",
            "--no-banner",
            "--redact=100",
            "--ignore-gitleaks-allow",
        ])
        .args(["--exit-code", "7", "--report-format", "template"])
        .arg("--report-template")
        .arg(&template)
        .arg("--report-path")
        .arg(&report)
        .arg("--gitleaks-ignore-path")
        .arg(&ignored)
        .arg("--config")
        .arg(&config)
        .arg(".")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("could not start Gitleaks")?;
    let status = wait_for_child(&mut child, Instant::now(), TIMEOUT)
        .context("the local credential scan did not finish within 120 seconds")?;
    ensure!(
        matches!(status.code(), Some(0 | FOUND_EXIT_CODE)),
        "Gitleaks returned an unexpected exit status"
    );
    let mut bytes = Vec::new();
    fs::File::open(&report)
        .context("Gitleaks did not produce a report")?
        .take(MAX_REPORT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_REPORT_BYTES,
        "Gitleaks report exceeds the size limit"
    );
    let detections: Vec<Detection> = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("Gitleaks did not return valid location records"))?;
    ensure!(
        detections.is_empty() == status.success(),
        "Gitleaks report and exit status disagree"
    );
    for detection in detections {
        record_detection(detection, &files, &mut review)?;
    }
    Ok(review)
}

fn stage_files(
    root: &Path,
    stage: &Path,
    paths: &[String],
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Result<BTreeMap<String, String>> {
    let mut files = BTreeMap::new();
    let mut total = 0;
    // Gitleaks also loads an ignore file from its scan root. Keep the
    // snapshot's copy as scan input under a name the scanner won't interpret.
    let occupied: BTreeSet<_> = paths
        .iter()
        .filter_map(|raw| relative_path(Path::new(raw)))
        .map(|relative| {
            relative
                .split('/')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase()
        })
        .collect();
    let ignore_alias = (0..)
        .map(|suffix| format!(".autoreview-gitleaks-input-{suffix}"))
        .find(|name| !occupied.contains(name))
        .expect("a finite set of reviewed paths cannot occupy every alias");
    for raw in paths.iter().collect::<BTreeSet<_>>() {
        let Some(relative) = relative_path(Path::new(raw)) else {
            coverage.push(issue(
                "invalid_target",
                None,
                "Gitleaks received an invalid review path.",
            ));
            continue;
        };
        let source = root.join(&relative);
        let entry = match source.symlink_metadata() {
            Ok(entry) => entry,
            // A deletion appears only in one of the two review snapshots.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                coverage.push(issue(
                    "target_unavailable",
                    Some(raw),
                    "Gitleaks could not read the review path.",
                ));
                continue;
            }
        };
        if !entry.is_file()
            || !source
                .canonicalize()
                .is_ok_and(|path| path.starts_with(root))
        {
            coverage.push(issue(
                "unsupported_target",
                Some(raw),
                "Gitleaks skipped a nonregular or out-of-snapshot review path.",
            ));
            continue;
        }
        if entry.len() > MAX_FILE_BYTES || total + entry.len() > MAX_STAGE_BYTES {
            coverage.push(issue(
                "target_size_limit",
                Some(raw),
                "Gitleaks skipped a file because the credential scan reached its size limit.",
            ));
            continue;
        }
        let first = relative.split('/').next().unwrap_or_default();
        let staged = if first.eq_ignore_ascii_case(".gitleaksignore") {
            format!("{ignore_alias}{}", &relative[first.len()..])
        } else {
            relative
        };
        let dest = stage.join(&staged);
        fs::create_dir_all(dest.parent().context("invalid staging file path")?)?;
        fs::copy(&source, &dest).context("could not stage a changed review file")?;
        files.insert(staged, raw.clone());
        total += entry.len();
    }
    Ok(files)
}

fn record_detection(
    detection: Detection,
    files: &BTreeMap<String, String>,
    review: &mut Review,
) -> Result<()> {
    let relative = relative_path(Path::new(&detection.file))
        .context("Gitleaks returned an invalid review path")?;
    let path = files
        .get(&relative)
        .context("Gitleaks reported a file outside the review targets")?;
    ensure!(
        (1..=128).contains(&detection.rule.len())
            && detection
                .rule
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            && detection.start_line > 0
            && detection.end_line >= detection.start_line,
        "Gitleaks returned invalid detector metadata or source coordinates"
    );
    let range = LocationRange {
        start_line: detection.start_line,
        end_line: Some(detection.end_line),
        start_col: (detection.start_column > 0).then_some(detection.start_column),
        end_col: (detection.end_column > 0).then_some(detection.end_column),
    };
    let mut finding = RULE.finding(
        path,
        range,
        &format!("Gitleaks detector: {}", detection.rule),
        format!("Gitleaks matched the {} credential signature. Remove the value and rotate it if it has been used.", detection.rule),
    );
    finding.severity = Severity::High;
    if let Some(meta) = &mut finding.meta {
        meta.insert("detectorId".into(), detection.rule.into());
    }
    review.sensitive.add(path, range);
    review.findings.push(finding);
    Ok(())
}

fn find_binary(repo: &Path, snapshot: &Path) -> Option<PathBuf> {
    let name = if cfg!(windows) {
        "gitleaks.exe"
    } else {
        "gitleaks"
    };
    env::split_paths(&env::var_os("PATH")?)
        .filter(|dir| dir.is_absolute())
        .filter_map(|dir| dir.join(name).canonicalize().ok())
        .find(|path| path.is_file() && !path.starts_with(repo) && !path.starts_with(snapshot))
}

fn issue(reason: &str, path: Option<&str>, detail: &str) -> AnalysisCoverageIssue {
    AnalysisCoverageIssue {
        analyzer: TOOL.into(),
        reason: reason.into(),
        scope: if path.is_some() { "file" } else { "analyzer" }.into(),
        path: path.map(str::to_owned),
        line: None,
        rule: Some(RULE.id.into()),
        detail: detail.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> Detection {
        Detection {
            file: "src/settings.txt".into(),
            rule: "example-detector".into(),
            start_line: 3,
            end_line: 4,
            start_column: 8,
            end_column: 18,
        }
    }

    #[test]
    fn report_uses_only_known_targets_and_omits_overlapping_details() {
        let paths = BTreeMap::from([("src/settings.txt".into(), "src/settings.txt".into())]);
        let mut review = Review::default();
        record_detection(example(), &paths, &mut review).unwrap();
        let outside = Detection {
            file: "../outside.txt".into(),
            ..example()
        };
        assert!(record_detection(outside, &paths, &mut review).is_err());
        let outside = Detection {
            file: "other.txt".into(),
            ..example()
        };
        assert!(record_detection(outside, &paths, &mut review).is_err());
        let invalid = Detection {
            rule: "unsafe\nparagraph".into(),
            ..example()
        };
        assert!(record_detection(invalid, &paths, &mut review).is_err());
        let finding = &review.findings[0];
        assert_eq!(
            finding.meta.as_ref().unwrap()["detectorId"],
            "example-detector"
        );
        assert_eq!(finding.location.range.start_col, Some(8));
        let mut neighboring = vec![
            RULE.finding(
                "src/settings.txt",
                LocationRange {
                    start_line: 4,
                    ..Default::default()
                },
                "unexpected sample material",
                "unexpected sample material".into(),
            ),
            RULE.finding(
                "src/settings.txt",
                LocationRange {
                    start_line: 5,
                    ..Default::default()
                },
                "safe material",
                "safe material".into(),
            ),
        ];
        let meta = neighboring[0].meta.as_mut().unwrap();
        meta.insert("rulePackId".into(), "shadow-pack".into());
        meta.insert(
            "subcategory".into(),
            serde_json::json!(["build.secret-handling"]),
        );
        meta.insert("proof".into(), "unexpected sample material".into());
        review.redact_excerpts(&mut neighboring);
        let json = serde_json::to_string(&neighboring).unwrap();
        assert!(!json.contains("unexpected sample material"));
        assert!(json.contains("safe material"));
        let retained = neighboring[0].meta.as_ref().unwrap();
        assert_eq!(retained["rulePackId"], "shadow-pack");
        assert_eq!(
            retained["subcategory"],
            serde_json::json!(["build.secret-handling"])
        );
    }

    #[test]
    fn staging_copies_review_targets_and_reports_limits() {
        let root = tempfile::tempdir().unwrap();
        let stage = tempfile::tempdir().unwrap();
        fs::write(root.path().join("selected.txt"), "expected").unwrap();
        fs::write(root.path().join("unselected.txt"), "ignored").unwrap();
        fs::write(root.path().join(".gitleaksignore"), "fixture path").unwrap();
        fs::write(
            root.path().join(".autoreview-gitleaks-input-0"),
            "existing source",
        )
        .unwrap();
        fs::File::create(root.path().join("large.txt"))
            .unwrap()
            .set_len(MAX_FILE_BYTES + 1)
            .unwrap();
        let mut coverage = Vec::new();
        let files = stage_files(
            &root.path().canonicalize().unwrap(),
            stage.path(),
            &[
                "selected.txt".into(),
                ".gitleaksignore".into(),
                ".autoreview-gitleaks-input-0".into(),
                "large.txt".into(),
                "deleted.txt".into(),
                "../outside.txt".into(),
            ],
            &mut coverage,
        )
        .unwrap();
        assert_eq!(
            files.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                ".autoreview-gitleaks-input-0",
                ".autoreview-gitleaks-input-1",
                "selected.txt"
            ]
        );
        assert_eq!(files[".autoreview-gitleaks-input-1"], ".gitleaksignore");
        assert!(!stage.path().join(".gitleaksignore").exists());
        assert_eq!(
            fs::read_to_string(stage.path().join("selected.txt")).unwrap(),
            "expected"
        );
        assert!(!stage.path().join("unselected.txt").exists());
        assert_eq!(
            coverage
                .iter()
                .map(|issue| issue.reason.as_str())
                .collect::<Vec<_>>(),
            ["invalid_target", "target_size_limit"]
        );
    }
}
