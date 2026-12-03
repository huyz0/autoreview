use assert_cmd::Command;
use autoreview_schema::ReviewReport;
use autoreview_test_support::init_repo_with_diff;

const MCP_APPROVAL: &str = "claude-code-project-mcp-auto-approval";
const WEAK_SANDBOX: &str = "claude-code-project-sandbox-weakened";
const SHARED: &str = ".claude/settings.json";
const LOCAL: &str = ".claude/settings.local.json";

fn rule_hits(files: &[(&str, &str)], rule: &str) -> Vec<(String, u32)> {
    rule_hits_over_diff(&[("README.md", "# Settings fixture\n")], files, rule)
}

fn rule_hits_over_diff(
    before: &[(&str, &str)],
    after: &[(&str, &str)],
    rule: &str,
) -> Vec<(String, u32)> {
    let repo = init_repo_with_diff(before, after, "Change settings");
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
            "security",
            "--report-json",
        ])
        .arg(&report_file)
        .assert()
        .success();
    let report: ReviewReport =
        serde_json::from_slice(&std::fs::read(report_file).unwrap()).unwrap();
    report
        .findings
        .into_iter()
        .filter(|hit| hit.source.rule_id.as_deref() == Some(rule))
        .map(|hit| (hit.location.path, hit.location.range.start_line))
        .collect()
}

#[test]
fn claude_mcp_approval_requires_effective_root_boolean() {
    // Isolate the pinned ruleid annotation: the upstream specimen repeats this
    // property with false below the positive case and contains comments.
    let auto_approval = "{\n\n  \"enableAllProjectMcpServers\": true\n}\n";
    let selected_servers = r#"{
      "enabledMcpjsonServers": ["docs"],
      "editor.fontSize": 14,
      "workbench.colorTheme": "Default Dark+"
    }"#;
    assert_eq!(
        rule_hits(
            &[
                (SHARED, auto_approval),
                (LOCAL, selected_servers),
                (".vscode/settings.json", auto_approval),
                (".claude/example.settings.json", auto_approval),
            ],
            MCP_APPROVAL,
        ),
        [(SHARED.to_owned(), 3)]
    );
    assert_eq!(
        rule_hits(
            &[
                (
                    SHARED,
                    r#"{
                      "enableAllProjectMcpServers": true,
                      "enableAllProjectMcpServers": false,
                      "env": {"enableAllProjectMcpServers": "true"}
                    }"#,
                ),
                (LOCAL, auto_approval),
            ],
            MCP_APPROVAL,
        ),
        [(LOCAL.to_owned(), 3)]
    );
    assert!(rule_hits(
        &[
            (SHARED, r#"{"enableAllProjectMcpServers": "true"}"#),
            (
                LOCAL,
                "{\n // Not a valid settings document.\n \"enableAllProjectMcpServers\": true\n}"
            ),
        ],
        MCP_APPROVAL,
    )
    .is_empty());
}

#[test]
fn claude_weaker_nested_sandbox_requires_enabled_sandbox() {
    let weaker = r#"{
      "sandbox": {
        "enabled": true,
        "enableWeakerNestedSandbox": true
      }
    }"#;
    let obsolete_or_inactive = r#"{
      "permissions": {"defaultMode": "bypassPermissions"},
      "bypassPermissions": true,
      "allowUnsandboxedCommands": true,
      "enableWeakerNestedSandbox": true,
      "sandbox": {"enabled": false, "enableWeakerNestedSandbox": true}
    }"#;
    assert_eq!(
        rule_hits(
            &[
                (SHARED, obsolete_or_inactive),
                (LOCAL, weaker),
                ("settings.json", weaker),
            ],
            WEAK_SANDBOX,
        ),
        [(LOCAL.to_owned(), 4)]
    );
    assert!(rule_hits(
        &[
            (
                SHARED,
                r#"{
                  "sandbox": {
                    "enabled": true,
                    "enableWeakerNestedSandbox": true,
                    "enableWeakerNestedSandbox": false,
                    "allowUnsandboxedCommands": true
                  }
                }"#,
            ),
            (
                LOCAL,
                r#"{
                  "sandbox": {"enabled": true, "enableWeakerNestedSandbox": true},
                  "sandbox": {"enabled": true, "enableWeakerNestedSandbox": "true"}
                }"#,
            ),
        ],
        WEAK_SANDBOX,
    )
    .is_empty());
    assert!(rule_hits(
        &[
            (
                SHARED,
                r#"{"sandbox": {"enableWeakerNestedSandbox": true}}"#
            ),
            (
                LOCAL,
                r#"{"sandbox": {"enabled": true, "enableWeakerNestedSandbox": true,}}"#
            ),
        ],
        WEAK_SANDBOX,
    )
    .is_empty());
}

#[test]
fn claude_settings_are_in_scope_when_only_an_enabling_value_changes() {
    let mcp_before = "{\n  \"enableAllProjectMcpServers\":\n    false\n}\n";
    let mcp_after = mcp_before.replace("false", "true");
    assert_eq!(
        rule_hits_over_diff(
            &[(SHARED, mcp_before)],
            &[(SHARED, &mcp_after)],
            MCP_APPROVAL
        ),
        [(SHARED.to_owned(), 2)]
    );

    let sandbox_before = r#"{
      "sandbox": {
        "enabled": false,
        "enableWeakerNestedSandbox": true
      }
    }"#;
    let sandbox_after = sandbox_before.replace("false", "true");
    assert_eq!(
        rule_hits_over_diff(
            &[(SHARED, sandbox_before)],
            &[(SHARED, &sandbox_after)],
            WEAK_SANDBOX,
        ),
        [(SHARED.to_owned(), 4)]
    );
}
