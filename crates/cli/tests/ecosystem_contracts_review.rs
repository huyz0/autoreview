use std::path::Path;

use assert_cmd::Command;
use autoreview_schema::{ReviewReport, Side};
use autoreview_test_support::init_repo;
use serde_json::{Value, json};

#[test]
fn effective_contract_regression_is_attributed_to_the_changed_old_configuration() {
    let repo = init_repo(&[
        ("server.kt", "val source = 1\n"),
        ("enabled-receive.yaml", "doubleReceive: true\n"),
    ]);
    std::fs::remove_file(repo.path().join("enabled-receive.yaml")).unwrap();
    repo.commit(&[], "Remove the body replay configuration");

    let fact = |cache| {
        json!({
            "kind":"ktor-receive", "sameServerCall":true, "firstReceiveConsumesBody":true,
            "secondReceiveReadsBody":true, "effectiveBodyCacheSupportsRepeat":cache
        })
    };
    let observation = |related: Value, cache| {
        json!({
            "site":{"id":"dual-receive","at":{"path":"server.kt","line":1},"related":related},
            "frameworkVersion":"3.3.3", "fact":fact(cache)
        })
    };
    let base = sha(repo.path(), "HEAD~1");
    let mut evidence = json!({
        "version":1, "base":base, "head":sha(repo.path(), "HEAD"), "producer":"ci:effective-ktor",
        "scopes":[{"module":"server","profile":"production",
            "before":[observation(json!([{"path":"enabled-receive.yaml","line":1}]), json!(true))],
            "after":[observation(json!([]), json!(false))]
        }]
    });
    let write = |evidence: &Value| {
        std::fs::create_dir_all(repo.path().join(".autoreview")).unwrap();
        std::fs::write(
            repo.path().join(".autoreview/ecosystem-contracts.json"),
            evidence.to_string(),
        )
        .unwrap();
    };
    write(&evidence);
    let report = review(repo.path(), true);
    let finding = report
        .findings
        .iter()
        .find(|finding| {
            finding.source.rule_id.as_deref() == Some("kotlin-ktor-receives-one-shot-body-twice")
        })
        .unwrap();
    assert_eq!(finding.location.path, "server.kt");
    assert!(
        finding.related_locations.iter().flatten().any(|location| {
            location.path == "enabled-receive.yaml" && location.side == Side::Old
        })
    );
    assert!(report.analysis_coverage.is_empty());

    evidence["scopes"][0]["after"][0]["fact"]["effectiveBodyCacheSupportsRepeat"] = Value::Null;
    write(&evidence);
    let unresolved = review(repo.path(), false);
    assert!(unresolved.findings.is_empty());
    assert!(unresolved.analysis_coverage.iter().any(|issue| {
        issue
            .detail
            .contains("kotlin-ktor-receives-one-shot-body-twice")
    }));

    evidence["head"] = json!(base);
    write(&evidence);
    let stale = review(repo.path(), false);
    assert!(stale.findings.is_empty());
    assert!(
        stale
            .analysis_coverage
            .iter()
            .any(|issue| issue.detail.contains("evidence revisions do not match"))
    );
}

#[test]
fn resource_timeout_evidence_replaces_only_the_matching_detachment_finding() {
    let repo = init_repo(&[("worker.rs", "use tokio::{spawn, time::timeout};\n")]);
    repo.commit(
        &[(
            "worker.rs",
            "use tokio::{spawn, time::timeout};\nasync fn example() {\n    let joined = spawn(work());\n    let _ = timeout(duration(), joined).await;\n    cleanup();\n    let unrelated = spawn(other_work());\n    let _ = timeout(duration(), unrelated).await;\n}\n",
        )],
        "Add two owned timeouts",
    );
    let evidence = json!({
        "version":1, "base":sha(repo.path(), "HEAD~1"), "head":sha(repo.path(), "HEAD"),
        "producer":"ci:task-ownership",
        "scopes":[{"module":"worker","profile":"test","before":[],"after":[{
            "site":{"id":"cleanup","at":{"path":"worker.rs","line":4},
                "related":[{"path":"worker.rs","line":5}]},
            "frameworkVersion":"1.54.1",
            "fact":{"kind":"tokio-resource-timeout","timeoutOwnsJoinHandle":true,
                "cleanupOnTimeout":true,"workerCanUseSameResource":true,
                "workerStoppedBeforeCleanup":false}
        }]}]
    });
    std::fs::create_dir_all(repo.path().join(".autoreview")).unwrap();
    std::fs::write(
        repo.path().join(".autoreview/ecosystem-contracts.json"),
        evidence.to_string(),
    )
    .unwrap();

    let report = review(repo.path(), false);
    assert!(
        report
            .analysis_coverage
            .iter()
            .all(|issue| issue.analyzer != "autoreview-ecosystem-contracts")
    );
    let timeouts: Vec<_> = report
        .findings
        .iter()
        .filter_map(|finding| {
            let rule = finding.source.rule_id.as_deref()?;
            rule.contains("timeout")
                .then_some((rule, finding.location.range.start_line))
        })
        .collect();
    assert_eq!(timeouts.len(), 2, "{timeouts:?}");
    assert!(timeouts.contains(&(
        "rust-tokio-timeout-cleans-up-resource-with-worker-active",
        4
    )));
    assert!(timeouts.contains(&("rust-timeout-consumes-join-handle", 7)));
}

#[test]
fn ecosystem_contract_findings_and_gaps_follow_selected_aspect() {
    let repo = init_repo(&[("workload.txt", "base\n")]);
    repo.commit(&[("workload.txt", "head\n")], "Change the workload profile");
    let observation = |id: &str, version: &str, fact: Value| json!({
        "site":{"id":id,"at":{"path":"workload.txt","line":1}},
        "frameworkVersion":version,"fact":fact,
    });
    let evidence = json!({
        "version":1,"base":sha(repo.path(),"HEAD~1"),"head":sha(repo.path(),"HEAD"),
        "producer":"ci:client-budget",
        "scopes":[{"module":"gateway","profile":"default","before":[],"after":[
            observation("client","0.12.28",json!({"kind":"client-boundary",
                "contract":"reqwest-connection-budget","sameTargetTransportAndRequestWorkload":true,
                "clientLifetimeChangeCausesExtraConnections":true,"connectionBudget":1,
                "observedOpenedConnections":4})),
            observation("stream","3.3.3",json!({"kind":"ktor-receive","sameServerCall":true,
                "firstReceiveConsumesBody":true,"secondReceiveReadsBody":true,
                "effectiveBodyCacheSupportsRepeat":null}))
        ]}]
    });
    let artifact_dir = repo.path().join(".autoreview");
    std::fs::create_dir_all(&artifact_dir).unwrap();
    std::fs::write(artifact_dir.join("ecosystem-contracts.json"), evidence.to_string()).unwrap();

    let performance = review_aspects(repo.path(), true, "performance");
    assert_eq!(performance.findings.len(), 1);
    assert_eq!(performance.findings[0].source.rule_id.as_deref(),
        Some("rust-reqwest-client-lifetime-exceeds-connection-budget"));
    assert!(performance.analysis_coverage.is_empty());

    let correctness = review(repo.path(), false);
    assert!(correctness.findings.is_empty());
    assert_eq!(correctness.analysis_coverage.len(), 1);
    assert!(correctness.analysis_coverage[0].detail.contains("kotlin-ktor-receives-one-shot-body-twice"));
}

fn sha(repo: &Path, reference: &str) -> String {
    let output = std::process::Command::new("git")
        .args(["rev-parse", reference])
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().into()
}

fn review(repo: &Path, require_complete: bool) -> ReviewReport {
    review_aspects(repo, require_complete, "correctness")
}

fn review_aspects(repo: &Path, require_complete: bool, aspects: &str) -> ReviewReport {
    let scratch = tempfile::tempdir().unwrap();
    let report = scratch.path().join("report.json");
    let mut command = Command::cargo_bin("autoreview").unwrap();
    command
        .current_dir(repo)
        .env("XDG_CACHE_HOME", scratch.path())
        .args([
            "diff",
            "--base",
            "HEAD~1",
            "--static-only",
            "--changed-lines",
            "--aspects",
            aspects,
            "--report-json",
        ])
        .arg(&report);
    if require_complete {
        command.arg("--require-complete");
    }
    command.assert().success();
    serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap()
}
