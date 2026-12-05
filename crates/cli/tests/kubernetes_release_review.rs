use std::path::Path;

use assert_cmd::Command;
use autoreview_schema::{ReviewReport, Side};
use autoreview_test_support::init_repo;
use serde_json::{json, Value};

#[test]
fn deleted_reference_grant_is_attributed_to_an_unchanged_route() {
    let route = json!({
        "apiVersion":"gateway.networking.k8s.io/v1", "kind":"HTTPRoute",
        "metadata":{"name":"app","namespace":"prod"},
        "spec":{"rules":[{"backendRefs":[{"name":"api","namespace":"backend","port":8080}]}]}
    });
    let service = json!({
        "apiVersion":"v1", "kind":"Service", "metadata":{"name":"api","namespace":"backend"},
        "spec":{"ports":[{"port":8080}]}
    });
    let grant = json!({
        "apiVersion":"gateway.networking.k8s.io/v1beta1", "kind":"ReferenceGrant",
        "metadata":{"name":"api","namespace":"backend"},
        "spec":{"from":[{"group":"gateway.networking.k8s.io","kind":"HTTPRoute","namespace":"prod"}],
                "to":[{"group":"","kind":"Service","name":"api"}]}
    });
    let repo = init_repo(&[
        (
            ".autoreview/config.yaml",
            "artifactChecks:\n  kubernetesReleaseEvidence: .autoreview/release.json\n",
        ),
        ("deploy/route.json", &route.to_string()),
        ("deploy/service.json", &service.to_string()),
        ("deploy/grant.json", &grant.to_string()),
    ]);
    std::fs::remove_file(repo.path().join("deploy/grant.json")).unwrap();
    repo.commit(&[], "Remove cross-namespace access");
    let resources = [
        location(route, "deploy/route.json", "app"),
        location(service, "deploy/service.json", "backend"),
    ];
    let mut old_resources = resources.to_vec();
    old_resources.push(location(grant, "deploy/grant.json", "backend"));
    let mut artifact = json!({
        "version": 1, "base": sha(repo.path(), "HEAD~1"), "head": sha(repo.path(), "HEAD"), "producer": "fixture",
        "scopes": [{"release":"app", "namespace":"prod", "kubernetesVersion":"1.34.0", "valuesProfile":"prod",
            "contracts":{"completeGateways":true}, "before":{"resources":old_resources}, "after":{"resources":resources}}]
    });
    write_artifact(repo.path(), &artifact);
    let report = review(repo.path(), true);
    let matching: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("kubernetes-gateway-route-loses-reference")
        })
        .collect();
    assert_eq!(matching.len(), 1);
    assert_eq!(matching[0].location.path, "deploy/route.json");
    assert!(matching[0]
        .related_locations
        .iter()
        .flatten()
        .any(|location| location.path == "deploy/grant.json" && location.side == Side::Old));
    assert!(report.analysis_coverage.is_empty());

    artifact["scopes"][0]["contracts"]["completeGateways"] = json!(false);
    write_artifact(repo.path(), &artifact);
    let partial = review(repo.path(), false);
    assert!(partial
        .findings
        .iter()
        .all(|finding| finding.source.tool != "autoreview-kubernetes-release"));
    assert!(partial.analysis_coverage.iter().any(|issue| issue
        .detail
        .contains("kubernetes-gateway-route-loses-reference")));

    artifact["head"] = json!(sha(repo.path(), "HEAD~1"));
    write_artifact(repo.path(), &artifact);
    let stale = review(repo.path(), false);
    assert!(stale
        .findings
        .iter()
        .all(|finding| finding.source.tool != "autoreview-kubernetes-release"));
    assert!(stale
        .analysis_coverage
        .iter()
        .any(|issue| issue.analyzer == "autoreview-kubernetes-release"
            && issue.reason == "coverage_incomplete"));
}

fn location(object: Value, path: &str, owner: &str) -> Value {
    json!({"object":object,"owner":owner,"at":{"path":path,"line":1}})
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

fn write_artifact(repo: &Path, evidence: &Value) {
    std::fs::write(repo.join(".autoreview/release.json"), evidence.to_string()).unwrap();
}

fn review(repo: &Path, require_complete: bool) -> ReviewReport {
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
            "correctness",
            "--report-json",
        ])
        .arg(&report);
    if require_complete {
        command.arg("--require-complete");
    }
    command.assert().success();
    serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap()
}
