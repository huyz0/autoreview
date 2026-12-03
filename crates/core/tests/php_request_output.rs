use autoreview_core::run_dataflow_check_with_coverage;
use autoreview_test_support::init_repo;

const ID: &str = "php-request-to-html-output";

#[test]
fn php_output_tracks_local_values_and_reports_unsupported_paths() {
    let source = r#"<?php
function renderPreview($showPreview) {
    $name = $_GET['name'];
    if ($showPreview) {
        $greeting = "Hello {$name}";
    } else {
        $greeting = 'Hello';
    }
    echo $greeting;
}
function renderEscaped($showPreview) {
    $greeting = $_POST['name'];
    if ($showPreview) {
        echo \htmlspecialchars($greeting, ENT_QUOTES, 'UTF-8');
        return;
    }
    $greeting = 'Preview disabled';
    print($greeting);
}
function renderAfterRefreshing($client) {
    $name = $_REQUEST['name'];
    $client->refresh();
    echo $name;
}
function renderFooter($template) {
    $template->initialize();
    echo 'Ready';
}
"#;
    let repo = init_repo(&[("index.php", source)]);
    let review =
        run_dataflow_check_with_coverage(repo.path(), repo.path(), &["index.php".into()], &[]);
    let finding_lines: Vec<_> = review
        .findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(ID))
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(finding_lines, [9]);
    let unsupported_lines: Vec<_> = review
        .coverage
        .iter()
        .filter(|issue| issue.rule.as_deref() == Some(ID))
        .filter_map(|issue| issue.line)
        .collect();
    assert_eq!(unsupported_lines, [22]);
}

#[test]
fn php_trim_keeps_request_provenance_for_bound_builtin_calls() {
    let regular = r#"<?php
function render() {
    $greeting = trim($_GET['name']);
    print($greeting);
}
function renderFixed() {
    echo rtrim('Welcome', $_GET['spacing']);
}
"#;
    let shadowed = r#"<?php
namespace Rendering;
function trim($value) {
    return 'Welcome';
}
function render() {
    echo trim($_POST['name']);
}
function renderBuiltin() {
    echo \ltrim($_POST['name']);
}
"#;
    let repo = init_repo(&[("regular.php", regular), ("shadowed.php", shadowed)]);
    let result = run_dataflow_check_with_coverage(
        repo.path(),
        repo.path(),
        &["regular.php".into(), "shadowed.php".into()],
        &[],
    );
    let hits = result
        .findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(ID))
        .map(|finding| {
            (
                finding.location.path.as_str(),
                finding.location.range.start_line,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(hits, [("regular.php", 4), ("shadowed.php", 10)]);
}
