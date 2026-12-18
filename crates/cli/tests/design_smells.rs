use std::collections::BTreeSet;
use std::path::Path;

use assert_cmd::Command;
use autoreview_schema::ReviewReport;
use autoreview_test_support::init_repo_with_diff;

fn design_review(repo: &Path) -> ReviewReport {
    review(repo, &["--aspects", "design"])
}

fn review(repo: &Path, extra: &[&str]) -> ReviewReport {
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
        ])
        .args(extra)
        .arg("--report-json")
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

#[test]
fn diff_skips_duplicate_blocks_in_lockfiles_and_generated_files() {
    let block = "    let total = compute(first, second);\n    if total > threshold {\n        record(\"exceeded\", total);\n        notify(total);\n    }\n";
    let twice = format!("fn one() {{\n{block}}}\n\nfn two() {{\n{block}}}\n");
    let lock_entry = "[[package]]\nname = \"same-crate\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"0000000000000000000000000000000000000000000000000000000000000000\"\n\n";
    let repo = init_repo_with_diff(
        &[("README.md", "# Generated files\n")],
        &[
            ("Cargo.lock", &lock_entry.repeat(3)),
            ("src/schema.rs", &format!("// @generated automatically by Diesel CLI.\n{twice}")),
            ("src/handwritten.rs", &twice),
        ],
        "Add generated and hand-written files",
    );
    let report = review(repo.path(), &[]);
    let flagged: BTreeSet<_> = report
        .findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some("duplicate-code-block"))
        .map(|finding| finding.location.path.as_str())
        .collect();
    assert_eq!(flagged, BTreeSet::from(["src/handwritten.rs"]));
}

#[test]
fn diff_skips_vendored_bundled_and_minified_files_for_every_check() {
    let block = "    let total = compute(first, second);\n    if total > threshold {\n        record(\"exceeded\", total);\n        notify(total);\n    }\n";
    let twice = format!("fn one() {{\n{block}}}\n\nfn two() {{\n{block}}}\n");
    let minified = format!("!function(){{{}}}();\n", "eval(input);var a=1;".repeat(200));
    let repo = init_repo_with_diff(
        &[("README.md", "# Vendored files\n")],
        &[
            ("vendor/lib.rs", &twice),
            ("packages/ui/dist/index.rs", &twice),
            (".yarn/releases/yarn-4.5.0.cjs", &minified),
            ("static/app.js", &minified),
            ("src/handwritten.rs", &twice),
        ],
        "Add vendored, bundled and hand-written files",
    );
    let report = review(repo.path(), &[]);
    let paths: BTreeSet<_> = report
        .findings
        .iter()
        .map(|finding| finding.location.path.as_str())
        .collect();
    assert_eq!(paths, BTreeSet::from(["src/handwritten.rs"]), "{:#?}", report.findings);
}
