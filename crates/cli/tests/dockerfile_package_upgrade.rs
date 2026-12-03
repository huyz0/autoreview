use assert_cmd::Command;
use autoreview_schema::ReviewReport;
use autoreview_test_support::init_repo_with_diff;

const RULE: &str = "dockerfile-package-upgrade-policy";
const SOURCE: &str = r#"FROM alpine:3.21
RUN apk upgrade
RUN apk add example=1
RUN apt-get update && apt-get dist-upgrade -y
RUN ["dnf", "update", "-y"]
RUN yum update -y curl
RUN zypper up -y
RUN dnf check-update
RUN echo "apk upgrade"
RUN apk upgrade ${PACKAGES}
"#;

#[test]
fn package_upgrade_policy_separates_global_and_targeted_operations() {
    assert!(hits("{}").is_empty());
    let options =
        "artifactChecks:\n  dockerfilePackageUpgrades:\n    - paths: ['prod/**/*.Dockerfile']\n";
    assert_eq!(hits(options), [2, 4, 5, 7]);
    let all = format!("{options}      includeTargeted: true\n");
    assert_eq!(hits(&all), [2, 4, 5, 6, 7]);
}

fn hits(config: &str) -> Vec<u32> {
    let repo = init_repo_with_diff(
        &[("README.md", "# Package policy fixture\n")],
        &[
            (".autoreview/config.yaml", config),
            ("prod/app.Dockerfile", SOURCE),
            ("dev/app.Dockerfile", SOURCE),
        ],
        "Add Dockerfile and package policy",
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
    let mut lines: Vec<_> = report
        .findings
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE))
        .map(|finding| {
            assert_eq!(finding.location.path, "prod/app.Dockerfile");
            finding.location.range.start_line
        })
        .collect();
    lines.sort_unstable();
    lines
}
