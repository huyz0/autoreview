use autoreview_core::run_framework_checks;
use autoreview_test_support::init_repo;

#[test]
fn reports_md5_only_when_a_password_sink_receives_its_digest() {
    let path = "md5-used-as-password.rb";
    let source = include_str!("fixtures/rules/ruby-digest-security/md5-used-as-password.rb");
    let repo = init_repo(&[(path, source)]);
    let findings: Vec<_> = run_framework_checks(repo.path(), &[path.into()])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some("ruby-md5-used-as-password"))
        .collect();
    assert_marked_lines(source, &findings, &["# finding"]);
}

fn assert_marked_lines(
    source: &str,
    findings: &[autoreview_schema::AgentFinding],
    markers: &[&str],
) {
    let mut actual: Vec<_> = findings
        .iter()
        .map(|finding| finding.location.range.start_line)
        .collect();
    actual.sort_unstable();
    let mut expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| markers.iter().any(|marker| line.ends_with(marker)))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    expected.sort_unstable();
    assert_eq!(actual, expected, "unexpected findings: {findings:#?}");
}
