use assert_cmd::Command;
use autoreview_schema::ReviewReport;
use autoreview_test_support::init_repo_with_diff;

const EMPTY_MESSAGE: &str = "semgrep-config-empty-rule-message";
const MISSING_SEPARATOR: &str = "semgrep-config-missing-pattern-list-separator";
const DUPLICATE_ID: &str = "semgrep-config-duplicate-rule-id";
const DUPLICATE_PATTERN: &str = "semgrep-config-duplicate-pattern";

fn exact_rule_hits(files: &[(&str, &str)], rule: &str) -> Vec<(String, u32)> {
    let repo = init_repo_with_diff(
        &[("README.md", "# YAML fixture\n")],
        files,
        "Add YAML rules",
    );
    let output = tempfile::tempdir().unwrap();
    let report_file = output.path().join("report.json");
    Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(repo.path())
        .env("XDG_CACHE_HOME", output.path())
        .args([
            "diff",
            "--base",
            "HEAD~1",
            "--static-only",
            "--changed-lines",
            "--aspects",
            "correctness",
            "--report-json",
        ])
        .arg(&report_file)
        .assert()
        .success();
    let report: ReviewReport =
        serde_json::from_slice(&std::fs::read(report_file).unwrap()).unwrap();
    let mut hits: Vec<_> = report
        .findings
        .into_iter()
        .filter(|hit| hit.source.rule_id.as_deref() == Some(rule))
        .map(|hit| (hit.location.path, hit.location.range.start_line))
        .collect();
    hits.sort_unstable();
    hits
}

#[test]
fn semgrep_duplicate_rule_ids_report_each_occurrence_in_the_same_file() {
    let rules = r#"rules:
  - id: queue-check
    severity: WARNING
    pattern: queue.submit(...)
  - id: distinct-check
    severity: WARNING
    pattern: queue.submit(...)
  - id: "queue-check"
    severity: INFO
    languages: [python]
    pattern: queue.send(...)
  - id: queue-check
    severity: ERROR
    pattern: queue.flush(...)
"#;
    let other_file = r#"rules:
  - id: queue-check
    severity: WARNING
    pattern: queue.submit(...)
"#;
    let unrelated = r#"rules:
  - id: queue-check
    severity: WARNING
    condition: queue_depth > 50
  - id: queue-check
    severity: WARNING
    condition: queue_depth > 80
"#;
    assert_eq!(
        exact_rule_hits(
            &[
                ("semgrep/queue.yaml", rules),
                ("semgrep/other.yaml", other_file),
                ("monitoring/unrelated.yaml", unrelated),
            ],
            DUPLICATE_ID,
        ),
        [2, 8, 12].map(|line| ("semgrep/queue.yaml".to_owned(), line))
    );
}

#[test]
fn semgrep_repeated_patterns_report_both_copies_without_a_languages_field() {
    let rules = r#"rules:
  - id: queue-rule
    message: Inspect the queue call.
    severity: INFO
    patterns:
      - pattern-either:
          - pattern: queue.submit(...)
          - pattern: "queue.submit(...)"
      - pattern-either:
          - pattern: queue.submit(...)
          - pattern: queue.send(...)
  - id: invalid-languages
    message: Inspect the queue call.
    severity: INFO
    languages: python
    pattern-either:
      - pattern: queue.submit(...)
      - pattern: "queue.submit(...)"
"#;
    assert_eq!(
        exact_rule_hits(&[("semgrep/queue.yaml", rules)], DUPLICATE_PATTERN),
        [7, 8].map(|line| ("semgrep/queue.yaml".to_owned(), line))
    );
}

#[test]
fn semgrep_empty_rule_message_requires_blank_string_and_recognizable_rule() {
    let blank_block = r#"rules:
  - id: queue-policy
    pattern: queue.submit(...)
    message: >-
    severity: WARNING
"#;
    let strings = r#"rules:
  - id: empty
    languages: [python]
    pattern: queue.submit(...)
    message: ""
    severity: WARNING
  - id: whitespace
    languages: [python]
    pattern: queue.submit(...)
    message: "  \t "
    severity: INFO
"#;
    let controls = r#"rules:
  - id: absent-value
    languages: [python]
    pattern: queue.submit(...)
    message:
    severity: WARNING
  - id: explicit-null
    languages: [python]
    pattern: queue.submit(...)
    message: null
    severity: WARNING
  - id: no-message-field
    languages: [python]
    pattern: queue.submit(...)
    severity: WARNING
  - id: invalid-severity
    pattern: queue.submit(...)
    severity: notice
    message: ""
  - id: "invalid id"
    pattern: queue.submit(...)
    severity: WARNING
    message: ""
  - id: fixed
    pattern: queue.submit(...)
    severity: WARNING
    message: >-
      Use the named background queue for recoverable work.
"#;
    let non_semgrep_notifications = r#"rules:
  - id: storage-capacity-warning
    severity: WARNING
    condition: used_bytes / total_bytes > 0.9
    message: ""
"#;
    assert_eq!(
        exact_rule_hits(
            &[
                ("semgrep/blank-block.yaml", blank_block),
                ("semgrep/blank-strings.yml", strings),
                ("semgrep/message-controls.yaml", controls),
                ("monitoring/notifications.yaml", non_semgrep_notifications),
            ],
            EMPTY_MESSAGE,
        ),
        [
            ("semgrep/blank-block.yaml".to_owned(), 4),
            ("semgrep/blank-strings.yml".to_owned(), 5),
            ("semgrep/blank-strings.yml".to_owned(), 10),
        ]
    );
}

#[test]
fn semgrep_missing_pattern_separator_requires_plain_key_in_legacy_group() {
    let fused = r#"rules:
  - id: fused-pattern
    message: Check the queue call.
    languages: [javascript]
    severity: WARNING
    patterns:
      -pattern: |
        queue.submit(...)
  - id: nested-fused-pattern
    message: Check the queue call.
    languages: [javascript]
    severity: WARNING
    patterns:
      - pattern-either:
          -pattern: queue.submit(...)
"#;
    let controls = r#"rules:
  - id: fixed
    message: Check the queue call.
    languages: [javascript]
    severity: WARNING
    patterns:
      - pattern: queue.submit(...)
  - id: quoted-key
    message: Check the queue call.
    languages: [javascript]
    severity: WARNING
    patterns:
      "-pattern": queue.submit(...)
  - id: unknown-key
    message: Check the queue call.
    languages: [javascript]
    severity: WARNING
    patterns:
      -custom-annotation: queue.submit(...)
  - id: non-group-data
    message: Check the queue call.
    languages: [javascript]
    severity: WARNING
    pattern: queue.submit(...)
    metadata:
      -pattern: example data
  - id: invalid-languages
    message: Check the queue call.
    languages: javascript
    severity: WARNING
    patterns:
      -pattern: queue.submit(...)
"#;
    let non_semgrep = r#"rules:
  - id: rewrite-payload
    message: Normalize the outgoing payload.
    severity: WARNING
    patterns:
      -pattern: payload-v1
"#;
    assert_eq!(
        exact_rule_hits(
            &[
                ("semgrep/fused.yaml", fused),
                ("semgrep/separator-controls.yaml", controls),
                ("gateway/rewrites.yaml", non_semgrep),
            ],
            MISSING_SEPARATOR,
        ),
        [
            ("semgrep/fused.yaml".to_owned(), 7),
            ("semgrep/fused.yaml".to_owned(), 15),
        ]
    );
}
