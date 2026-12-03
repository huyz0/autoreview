use autoreview_core::run_framework_checks;
use autoreview_test_support::init_repo;

const RULE: &str = "ruby-jwt-hardcoded-hmac-key";

#[test]
fn reports_static_hmac_keys_used_by_jwt_encode_and_verified_decode() {
    let path = "positive.rb";
    let source = include_str!("fixtures/rules/ruby-jwt-hardcoded-hmac-key/positive.rb");
    let repo = init_repo(&[(path, source)]);
    let findings: Vec<_> = run_framework_checks(repo.path(), &[path.into()])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE))
        .collect();

    let mut actual: Vec<_> = findings
        .iter()
        .map(|finding| finding.location.range.start_line)
        .collect();
    actual.sort_unstable();
    let mut expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# finding"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    expected.sort_unstable();
    assert_eq!(
        actual, expected,
        "unexpected JWT finding lines: {findings:#?}"
    );
    let serialized = serde_json::to_string(&findings).unwrap();
    for canary in [
        "fixture-only-key-canary-one",
        "fixture-only-key-canary-two",
        "fixture-only-key-canary-three",
        "fixture-only-key-canary-four",
    ] {
        assert!(
            !serialized.contains(canary),
            "sensitive value leaked: {canary}"
        );
    }
}

#[test]
fn leaves_runtime_keys_non_hmac_contexts_and_shadowed_jwt_clean() {
    let files = [
        (
            "negative.rb",
            include_str!("fixtures/rules/ruby-jwt-hardcoded-hmac-key/negative.rb"),
        ),
        (
            "shadowed.rb",
            include_str!("fixtures/rules/ruby-jwt-hardcoded-hmac-key/shadowed.rb"),
        ),
    ];
    let repo = init_repo(&files);
    let findings: Vec<_> =
        run_framework_checks(repo.path(), &["negative.rb".into(), "shadowed.rb".into()])
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE))
            .collect();
    assert!(findings.is_empty(), "unexpected findings: {findings:#?}");
}
