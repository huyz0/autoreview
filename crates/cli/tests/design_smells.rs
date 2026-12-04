use std::collections::BTreeSet;
use std::path::Path;

use assert_cmd::Command;
use autoreview_schema::ReviewReport;
use autoreview_test_support::init_repo_with_diff;

fn design_review(repo: &Path) -> ReviewReport {
    let output = tempfile::tempdir().unwrap();
    let report_file = output.path().join("report.json");
    Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(repo)
        .env("XDG_CACHE_HOME", output.path())
        .args([
            "diff",
            "--base",
            "HEAD~1",
            "--static-only",
            "--changed-lines",
            "--aspects",
            "design",
            "--report-json",
        ])
        .arg(&report_file)
        .assert()
        .success();
    serde_json::from_slice(&std::fs::read(report_file).unwrap()).unwrap()
}

#[test]
fn design_diff_reaches_new_source_and_configuration_analyzers() {
    let mut python = String::from("class Scheduler:\n");
    for i in 0..21 {
        python.push_str(&format!("    def task_{i}(self): return {i}\n"));
    }
    let repo = init_repo_with_diff(
        &[("README.md", "# Design smells\n")],
        &[
            ("scheduler.py", &python),
            ("Dockerfile", "FROM scratch\nEXPOSE 80 80/tcp 80/udp\n"),
            ("compose.yaml", "version: '3.9'\nservices: {app: {image: busybox, environment: [MODE=prod, MODE]}}\n"),
            ("nginx.conf", "http { server { location /a { return 200; } location /a { return 400; } } }\n"),
            ("pod.yaml", "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: app\n    env: [{name: MODE, value: one}, {name: MODE, value: two}]\n"),
        ],
        "Add source and configuration smells",
    );
    let report = design_review(repo.path());
    let hits: BTreeSet<_> = report
        .findings
        .iter()
        .filter_map(|finding| finding.source.rule_id.as_deref())
        .collect();
    let expected = BTreeSet::from([
        "docker-compose-duplicate-environment-name",
        "docker-compose-obsolete-version",
        "dockerfile-duplicate-expose-port",
        "god-class",
        "kubernetes-duplicate-container-env",
        "nginx-duplicate-literal-location",
    ]);
    assert!(expected.is_subset(&hits), "{hits:#?}");
}
