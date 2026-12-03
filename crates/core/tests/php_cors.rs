use autoreview_core::analyzers::framework_checks::run_framework_checks;
use autoreview_schema::Severity;
use autoreview_test_support::init_repo;

#[test]
fn audits_literal_wildcard_access_control_allow_origin_headers() {
    let path = "src/cors.php";
    let source = r#"<?php
namespace testing;
header("Access-Control-Allow-Origin: *");
header("Access-Control-Allow-Origin:* ");
Header('access-control-allow-origin: *');
header("Access-Control-Allow-Origin: *something*");
header("Access-Control-Allow-Origin : *");
header("Other-Property: *");
header('Access-Control-Allow-Origin: https://public.example');
header($origin);
$response->header("Access-Control-Allow-Origin: *");
header("Access-Control-Allow-Origin: *", false, 200);
\header('Access-Control-Allow-Origin: *', false);
"#;
    let repo = init_repo(&[(path, source)]);
    let findings: Vec<_> = run_framework_checks(repo.path(), &[path.into()])
        .into_iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("php-permissive-cors-wildcard-origin")
        })
        .collect();
    assert_eq!(
        findings
            .iter()
            .map(|finding| finding.location.range.start_line)
            .collect::<Vec<_>>(),
        [3, 4, 5, 12, 13]
    );
    assert!(findings
        .iter()
        .all(|finding| finding.severity == Severity::Low));
}

#[test]
fn skips_namespaced_header_lookalikes_but_keeps_explicit_global_builtin() {
    let shadowed = "shadowed.php";
    let shadowed_source = r#"<?php
namespace shadowed;
function header($value) {}
header("Access-Control-Allow-Origin: *");
\header("Access-Control-Allow-Origin: *");
"#;
    let imported = "imported.php";
    let imported_source = r#"<?php
namespace imported;
use
    function local\header;
header("Access-Control-Allow-Origin: *");
\header("Access-Control-Allow-Origin: *");
"#;
    let grouped = "grouped.php";
    let grouped_source = r#"<?php
namespace grouped;
use local\{
    function header
};
header("Access-Control-Allow-Origin: *");
\header("Access-Control-Allow-Origin: *");
"#;
    let repo = init_repo(&[
        (shadowed, shadowed_source),
        (imported, imported_source),
        (grouped, grouped_source),
    ]);
    let findings: Vec<_> = run_framework_checks(
        repo.path(),
        &[shadowed.into(), imported.into(), grouped.into()],
    )
    .into_iter()
    .filter(|finding| {
        finding.source.rule_id.as_deref() == Some("php-permissive-cors-wildcard-origin")
    })
    .map(|finding| (finding.location.path, finding.location.range.start_line))
    .collect();
    assert_eq!(
        findings,
        [
            (shadowed.into(), 5),
            (imported.into(), 6),
            (grouped.into(), 7),
        ]
    );
}
