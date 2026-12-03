use assert_cmd::Command;
use autoreview_schema::ReviewReport;
use autoreview_test_support::init_repo_with_diff;

const SECRET: &str = "dockerfile-secret-in-build-arg-or-env";
const ZYPPER_CACHE: &str = "dockerfile-zypper-metadata-cache-retained";
const CANARY: &str = "demo-dockerfile-fixture-value";

fn exact_dockerfile_hits(source: &str, rule: &str) -> Vec<u32> {
    let repo = init_repo_with_diff(
        &[("README.md", "# Dockerfile fixture\n")],
        &[("Dockerfile", source)],
        "Add Dockerfile fixture",
    );
    let output = tempfile::tempdir().unwrap();
    let report_file = output.path().join("report.json");
    let run = Command::cargo_bin("autoreview")
        .unwrap()
        .current_dir(repo.path())
        .env("XDG_CACHE_HOME", output.path())
        .args([
            "diff",
            "--base",
            "HEAD~1",
            "--static-only",
            "--changed-lines",
            "--report-json",
        ])
        .arg(&report_file)
        .assert()
        .success();
    assert!(!String::from_utf8_lossy(&run.get_output().stdout).contains(CANARY));
    let report = std::fs::read_to_string(report_file).unwrap();
    assert!(!report.contains(CANARY));
    let report: ReviewReport = serde_json::from_str(&report).unwrap();
    assert!(report.analysis_coverage.is_empty());
    let mut lines: Vec<_> = report
        .findings
        .into_iter()
        .filter(|hit| hit.source.rule_id.as_deref() == Some(rule))
        .map(|hit| {
            assert_eq!(hit.location.path, "Dockerfile");
            hit.location.range.start_line
        })
        .collect();
    lines.sort_unstable();
    lines
}

#[test]
fn dockerfile_secret_keys_are_reported_without_literal_values() {
    let source = format!(
        r#"ARG SECRET_KEY_BASE={CANARY}
FROM alpine:3.21
ARG DJANGO_SECRET_KEY={CANARY}
ENV web_secret_key={CANARY}
ARG PROJECT_SECRET_KEY_BASE=identifier
ARG SECRET_KEY_PATH=/run/secrets/app
ARG SERVICE_KEY=dispatch
ARG PUBLIC_KEY=/etc/ssl/pem
ENV SIGNING_KEY_ID=public-id
RUN --mount=type=secret,id=dispatch_key true
"#,
    );
    assert_eq!(exact_dockerfile_hits(&source, SECRET), [1, 3, 4]);
}

#[test]
fn dockerfile_zypper_refresh_tracks_same_layer_metadata_cleanup() {
    let source = r#"FROM opensuse/leap:15.6
RUN zypper refresh
RUN zypper refresh && zypper clean
RUN zypper refresh && zypper clean --all
RUN zypper cc -a && zypper ref
RUN --mount=type=cache,target=/var/cache/zypp zypper refresh
RUN --mount=type=cache,target=/var/cache/zypp-other zypper refresh
RUN zypper refresh && zypper clean --all repo-oss
RUN zypper --version
RUN zypper --no-refresh install -y curl
RUN zypper refresh && false
RUN ["zypper", "refresh"]
RUN --mount=type=cache,target=/var/cache/zypp/raw zypper refresh
RUN --mount=type=cache,target=/var/cache/zypp/raw --mount=type=cache,target=/var/cache/zypp/solv zypper refresh
RUN zypper refresh && rm -rf /var/cache/zypp
RUN zypper refresh && zypper clean -a || true
RUN zypper install -y curl
"#;
    assert_eq!(
        exact_dockerfile_hits(source, ZYPPER_CACHE),
        [2, 3, 5, 7, 8, 12, 13, 16]
    );
}
