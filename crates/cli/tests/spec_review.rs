use std::path::Path;

use assert_cmd::Command;
use autoreview_test_support::init_repo;
use serde_json::Value;

const SPEC: &str = ".autoreview/spec.md";
const PLAN: &str = ".autoreview/plan.md";
const POLICY: &str = ".autoreview/architecture.yaml";
const ARCHITECTURE: &str = "architecture:
  layers:
    - {name: domain, match: [domain/**]}
    - {name: persistence, match: [db/**]}
  rules:
    - forbid: {from: domain, to: [persistence]}
";

fn review(repo: &Path, base: Option<&str>, passed: bool) -> Value {
    let args = base.map(|base| ["--base", base]);
    review_with(
        repo,
        args.as_ref().map_or(&[], |args| args.as_slice()),
        passed,
    )
}

fn review_with(repo: &Path, args: &[&str], passed: bool) -> Value {
    let mut command = Command::cargo_bin("autoreview").unwrap();
    command
        .current_dir(repo)
        .args(["spec", "review", "--json"])
        .args(args);
    let result = command.output().unwrap();
    assert_eq!(
        result.status.success(),
        passed,
        "{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr),
    );
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["passed"], passed);
    report
}

fn head(repo: &Path) -> String {
    let output = std::process::Command::new("git")
        .current_dir(repo)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

#[test]
fn ci_evidence_requires_a_unique_result_for_the_exact_checked_commit() {
    let repo = init_repo(&[
        (
            SPEC,
            "# Pool\n## Acceptance Criteria\n- [AC-1] Packaging smoke test passes\n",
        ),
        (
            PLAN,
            "# Plan\n## Tasks\n- Test the published package [AC-1]\n",
        ),
        (
            ".autoreview/spec-evidence.yaml",
            "bindings:\n  - criterion: AC-1\n    check: {kind: ci, id: package-smoke}\n",
        ),
    ]);
    let checked = head(repo.path());
    repo.commit(&[("README.md", "new revision\n")], "advance worktree");
    let current = head(repo.path());
    let args = ["--head", checked.as_str(), "--ci-results", "ci.json"];
    for (commit, statuses, expected) in [
        (checked.as_str(), vec!["passed"], "satisfied"),
        (checked.as_str(), vec!["failed"], "not-satisfied"),
        (checked.as_str(), vec!["skipped"], "unverified"),
        (checked.as_str(), vec!["cancelled"], "unverified"),
        (checked.as_str(), vec!["not-run"], "unverified"),
        (checked.as_str(), vec![], "unverified"),
        (checked.as_str(), vec!["passed", "failed"], "unverified"),
        (current.as_str(), vec!["passed"], "unverified"),
        (&checked[..7], vec!["passed"], "unverified"),
    ] {
        let checks: Vec<_> = statuses.into_iter().map(|status| serde_json::json!({"id": "package-smoke", "status": status, "runUrl": "https://example.test/ci/1"})).collect();
        let data = serde_json::json!({"commit": commit, "checks": checks});
        std::fs::write(repo.path().join("ci.json"), data.to_string()).unwrap();
        let report = review_with(repo.path(), &args, expected == "satisfied");
        let evidence = &report["evidence"];
        assert_eq!(evidence["checkedCommit"], checked);
        assert_eq!(evidence["criteria"][0]["id"], "AC-1");
        assert_eq!(
            evidence["criteria"][0]["checks"][0]["check"]["id"],
            "package-smoke"
        );
        assert_eq!(evidence["criteria"][0]["verdict"], expected, "{report}");
    }
    let report = review_with(repo.path(), &[], false);
    assert_eq!(report["evidence"]["checkedCommit"], current);
    assert_eq!(report["evidence"]["criteria"][0]["verdict"], "unverified");
}

#[test]
fn npm_evidence_checks_the_snapshot_and_leaves_skipped_packages_unverified() {
    let manifest = "package.json";
    let broken = r#"{"name":"pool","version":"1.0.0","main":"index.js","files":["index.js"]}"#;
    let repo = init_repo(&[
        (SPEC, "# Pool\n## Acceptance Criteria\n- [AC-1] Ship diagnostics alongside the entry point\n"),
        (PLAN, "# Plan\n## Tasks\n- Test the published package [AC-1]\n"),
        (".autoreview/spec-evidence.yaml", "bindings:\n  - criterion: AC-1\n    check: {kind: rule, id: npm-package-missing-entry-dependency, path: package.json}\n"),
        (manifest, broken),
        ("index.js", "const diagnostics = require('./diagnostics');\nmodule.exports = diagnostics;\n"),
        ("diagnostics.js", "module.exports = {};\n"),
    ]);
    let before = head(repo.path());
    let fixed = broken.replace(
        "\"files\":[\"index.js\"]",
        "\"files\":[\"index.js\",\"diagnostics.js\"]",
    );
    repo.commit(&[(manifest, &fixed)], "ship diagnostics");
    let after = head(repo.path());
    let scripted = fixed.replacen('{', "{\"scripts\":{\"prepack\":\"exit 1\"},", 1);
    repo.commit(&[(manifest, &scripted)], "add a publish-time build");
    let skipped = review_with(repo.path(), &[], false);
    let check = &skipped["evidence"]["criteria"][0]["checks"][0];
    assert_eq!(check["verdict"], "unverified");
    assert!(check["detail"]
        .as_str()
        .unwrap()
        .contains("publish-time build script"));

    let npm = if cfg!(windows) { "npm.cmd" } else { "npm" };
    if !std::process::Command::new(npm)
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
    {
        eprintln!("skipping npm evidence fixtures: npm is unavailable");
        let missing_tool = review_with(repo.path(), &["--head", &before], false);
        assert_eq!(
            missing_tool["evidence"]["criteria"][0]["verdict"],
            "unverified"
        );
        return;
    }
    let failed = review_with(repo.path(), &["--head", &before], false);
    let evidence = &failed["evidence"];
    assert_eq!(evidence["checkedCommit"], before);
    assert_eq!(evidence["criteria"][0]["verdict"], "not-satisfied");
    assert_eq!(
        evidence["criteria"][0]["checks"][0]["locations"][0]["path"],
        "index.js"
    );
    let clean = review_with(repo.path(), &["--head", &after], true);
    assert_eq!(clean["evidence"]["checkedCommit"], after);
    assert_eq!(clean["evidence"]["criteria"][0]["verdict"], "satisfied");
}

#[test]
fn accepts_untouched_legacy_criteria_with_new_ids_and_reads_uncommitted_docs() {
    let repo = init_repo(&[
        (
            SPEC,
            "# Cache\n\n## Acceptance Criteria\n- Expired entries are removed\n",
        ),
        (POLICY, ARCHITECTURE),
    ]);
    let spec = "# Cache\n\n## Acceptance Criteria\n- [AC-1] Expired entries are removed\n- [AC-2] Retry only on timeout\n";
    let plan = "# Plan\n\n## Tasks\n- [ ] Cover expiry [AC-1] and retries [AC-2]\n\n## Dependencies\n- persistence -> domain\n";
    std::fs::write(repo.path().join(SPEC), spec).unwrap();
    std::fs::write(repo.path().join(PLAN), plan).unwrap();

    assert_eq!(
        review(repo.path(), Some("HEAD"), true)["issues"],
        serde_json::json!([])
    );
    assert_eq!(
        std::fs::read_to_string(repo.path().join(SPEC)).unwrap(),
        spec
    );
    assert_eq!(
        std::fs::read_to_string(repo.path().join(PLAN)).unwrap(),
        plan
    );
}

#[test]
fn reports_dropped_criterion_uncovered_work_and_forbidden_edge_at_their_sources() {
    let repo = init_repo(&[
        (SPEC, "# Cache\n\n## Acceptance Criteria\n- [AC-1] Expired entries are removed\n- [AC-2] Never retry a rejection\n"),
        (POLICY, ARCHITECTURE),
    ]);
    std::fs::write(
        repo.path().join(SPEC),
        "# Cache\n\n## Acceptance Criteria\n- [AC-1] Expired entries are removed\n",
    )
    .unwrap();
    std::fs::write(
        repo.path().join(PLAN),
        "# Plan\n\n## Tasks\n- Work on [AC-9]\n\n## Dependencies\n- domain -> persistence\n",
    )
    .unwrap();
    let proposed_policy = ARCHITECTURE.replace(
        "from: domain, to: [persistence]",
        "from: persistence, to: [domain]",
    );
    std::fs::write(repo.path().join(POLICY), proposed_policy).unwrap();

    let report = review(repo.path(), Some("HEAD"), false);
    let issues = report["issues"].as_array().unwrap();
    let expected = [
        ("dropped-criterion", SPEC, 5),
        ("criterion-without-task", SPEC, 4),
        ("unknown-criterion", PLAN, 4),
        ("forbidden-dependency", PLAN, 7),
    ];
    assert_eq!(issues.len(), expected.len(), "{report}");
    for (code, path, line) in expected {
        let issue = issues.iter().find(|issue| issue["code"] == code).unwrap();
        assert_eq!(issue["path"], path);
        assert_eq!(issue["line"], line);
        if code == "dropped-criterion" {
            assert_eq!(issue["revision"], report["base"]);
        }
    }
}

#[test]
fn verifies_explicit_removals_and_allows_the_committed_record_to_persist() {
    let repo = init_repo(&[(
        SPEC,
        "# Cache\n\n## Acceptance Criteria\n- [AC-1] Support a retired transport\n",
    )]);
    let spec = "# Cache\n\n## Removed Criteria\n- [AC-1] The transport was retired in v2\n";
    let plan = "# Plan\n\n## Tasks\n";
    std::fs::write(repo.path().join(SPEC), spec).unwrap();
    std::fs::write(repo.path().join(PLAN), plan).unwrap();

    assert_eq!(
        review(repo.path(), None, false)["issues"][0]["code"],
        "missing-baseline"
    );
    review(repo.path(), Some("HEAD"), true);
    repo.commit(&[(SPEC, spec), (PLAN, plan)], "Record intentional removal");
    review(repo.path(), Some("HEAD"), true);
}

#[test]
fn distinguishes_duplicate_ids_and_ignores_examples_in_fences() {
    let repo = init_repo(&[
        (SPEC, "# Cache\n\n## Acceptance Criteria\n- [AC-1] Expired entries are removed\n- [AC-1] Retry only on timeout\n"),
        (PLAN, "# Plan\n\n## Tasks\n```md\n- Cover expiry [AC-1]\n```\n<!--\n- Draft task [AC-1]\n-->\n"),
    ]);

    let report = review(repo.path(), None, false);
    assert_eq!(report["issues"][0]["code"], "duplicate-criterion");
    assert_eq!(report["issues"][0]["line"], 5);
    assert_eq!(report["issues"][1]["code"], "criterion-without-task");
}
