use assert_cmd::Command;
use autoreview_schema::ReviewReport;
use autoreview_test_support::init_repo_with_diff;

const MANIFEST: &str = r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
      containers:
        - name: safe
          image: app:v1
          securityContext: {readOnlyRootFilesystem: true}
        - name: root
          image: app:v1
          securityContext:
            runAsNonRoot: false
            readOnlyRootFilesystem: false
      initContainers:
        - name: permissions
          image: tools:v1
      ephemeralContainers:
        - name: debugger
          image: tools:v1
          securityContext: {runAsNonRoot: "false", readOnlyRootFilesystem: true}
"#;

#[test]
fn scoped_kubernetes_policy_observes_inheritance_overrides_and_container_kinds() {
    assert!(policy_hits("{}").is_empty());
    assert_eq!(
        policy_hits(
            r#"artifactChecks:
  kubernetesRunAsNonRoot: ["deploy/prod/**/*.yaml"]
  kubernetesDisallowPrivilegeEscalation: ["deploy/prod/**/*.yaml"]
  kubernetesReadOnlyRootFilesystem: ["deploy/prod/**/*.yaml"]
"#,
        ),
        [
            ("kubernetes-read-only-root-filesystem-policy".into(), 18),
            ("kubernetes-read-only-root-filesystem-policy".into(), 20),
            (
                "kubernetes-require-no-privilege-escalation-policy".into(),
                11
            ),
            (
                "kubernetes-require-no-privilege-escalation-policy".into(),
                14
            ),
            (
                "kubernetes-require-no-privilege-escalation-policy".into(),
                20
            ),
            (
                "kubernetes-require-no-privilege-escalation-policy".into(),
                23
            ),
            ("kubernetes-run-as-non-root-policy".into(), 17),
        ]
    );
}

fn policy_hits(config: &str) -> Vec<(String, u32)> {
    let repo = init_repo_with_diff(
        &[("README.md", "# Deployment")],
        &[
            (".autoreview/config.yaml", config),
            ("deploy/prod/api.yaml", MANIFEST),
            ("deploy/dev/api.yaml", MANIFEST),
        ],
        "Check workload manifests",
    );
    let output = tempfile::tempdir().unwrap();
    let report = output.path().join("report.json");
    Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(repo.path())
        .env("XDG_CACHE_HOME", output.path())
        .args(["diff", "--base", "HEAD~1", "--static-only", "--report-json"])
        .arg(&report)
        .assert()
        .success();
    let report: ReviewReport = serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap();
    assert!(report.analysis_coverage.is_empty());
    let mut hits: Vec<_> = report
        .findings
        .into_iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id?;
            matches!(
                id.as_str(),
                "kubernetes-run-as-non-root-policy"
                    | "kubernetes-read-only-root-filesystem-policy"
                    | "kubernetes-require-no-privilege-escalation-policy"
            )
            .then(|| {
                assert_eq!(finding.location.path, "deploy/prod/api.yaml");
                (id, finding.location.range.start_line)
            })
        })
        .collect();
    hits.sort_unstable();
    hits
}
