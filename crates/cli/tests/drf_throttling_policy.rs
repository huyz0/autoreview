use assert_cmd::Command;
use autoreview_schema::ReviewReport;
use autoreview_test_support::init_repo_with_diff;

#[test]
fn django_default_throttle_policy_uses_the_final_proven_settings_assignment() {
    let source = r#"REST_FRAMEWORK = {
    'DEFAULT_THROTTLE_CLASSES': ['rest_framework.throttling.AnonRateThrottle'],
    'DEFAULT_THROTTLE_RATES': {'anon': '100/day'},
}
REST_FRAMEWORK = {'PAGE_SIZE': 10}
"#;
    for config in [
        "{}",
        "artifactChecks:\n  djangoRestFrameworkDefaultThrottling: true\n",
    ] {
        let repo = init_repo_with_diff(
            &[("README.md", "# Fixture\n")],
            &[
                (".autoreview/config.yaml", config),
                ("app/settings.py", source),
                (
                    "other/settings.py",
                    &source[..source.rfind("REST_FRAMEWORK").unwrap()],
                ),
                ("other/not_settings.py", source),
                (
                    "dynamic/settings.py",
                    "REST_FRAMEWORK = {}\nREST_FRAMEWORK.update(overrides)\n",
                ),
                (
                    "custom/settings.py",
                    "REST_FRAMEWORK = {'DEFAULT_THROTTLE_CLASSES': ['project.AdaptiveThrottle']}\n",
                ),
            ],
            "Add Django settings",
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
        let hits: Vec<_> = report
            .findings
            .into_iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref()
                    == Some("django-rest-framework-default-throttling-required")
            })
            .map(|finding| (finding.location.path, finding.location.range.start_line))
            .collect();
        if config == "{}" {
            assert!(hits.is_empty());
        } else {
            assert_eq!(hits, [("app/settings.py".into(), 5)]);
        }
    }
}
