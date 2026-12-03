use autoreview_core::{list_builtin_rules, run_framework_checks};
use std::fs;

#[test]
fn resolves_angular_parameter_properties_and_string_sources() {
    const RULE: &str = "typescript-angular-domsanitizer-bypass";
    assert_eq!(
        list_builtin_rules()
            .iter()
            .filter(|rule| rule.id == RULE)
            .count(),
        1
    );
    let repo = tempfile::tempdir().unwrap();
    let fixtures = [
        (
            "positive.ts",
            include_str!("fixtures/rules/angular-domsanitizer-bypass/positive.ts"),
        ),
        (
            "negative.ts",
            include_str!("fixtures/rules/angular-domsanitizer-bypass/negative.ts"),
        ),
    ];
    for (path, source) in fixtures {
        fs::write(repo.path().join(path), source).unwrap();
    }
    let paths = fixtures.map(|(path, _)| path.to_owned());
    let matches: Vec<_> = run_framework_checks(repo.path(), &paths)
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE))
        .map(|finding| (finding.location.path, finding.location.range.start_line))
        .collect();
    let expected: Vec<_> = (7..=11)
        .map(|line| ("positive.ts".to_owned(), line))
        .collect();
    assert_eq!(matches, expected);
}
