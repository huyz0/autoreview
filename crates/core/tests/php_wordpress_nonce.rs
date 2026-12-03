use autoreview_core::analyzers::framework_checks::run_framework_checks;
use autoreview_test_support::init_repo;

const RULE_ID: &str = "wp-csrf-audit";

fn replay(files: &[(&str, &str)]) -> Vec<(String, u32)> {
    let repo = init_repo(files);
    let changed = files
        .iter()
        .map(|(path, _)| (*path).into())
        .collect::<Vec<_>>();
    run_framework_checks(repo.path(), &changed)
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE_ID))
        .map(|finding| (finding.location.path, finding.location.range.start_line))
        .collect()
}

#[test]
fn matches_positive_and_preserves_clean_cases_from_pinned_semgrep_fixture() {
    // semgrep/semgrep-rules@a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2
    // php/wordpress-plugins/security/audit/wp-csrf-audit.php
    let source = r#"<?php

// Discarded boolean false argument.
check_ajax_referer( 'wpforms-admin', 'nonce', false );

// WordPress handles a failed check.
check_ajax_referer( 'wpforms-admin', 'nonce', true );


// Default WordPress failure handling.
check_ajax_referer( 'wpforms-admin', 'nonce' );
"#;
    let path = "site/wp-content/plugins/example/admin.php";
    assert_eq!(replay(&[(path, source)]), [(path.into(), 4)]);
    assert!(replay(&[("site/not-wp-content/plugins/example/admin.php", source)]).is_empty());
}

#[test]
fn only_reports_discarded_literal_false_on_wordpress_function_calls() {
    let path = "wp-content/plugins/example/admin.php";
    let source = r#"<?php
namespace Example;
use function Other\clean_nonce;
function handle_update() {
    if (false === check_ajax_referer('save-settings', 'nonce', false)) {
        wp_send_json_error('Invalid nonce', 403);
    }
    $valid = check_ajax_referer('save-settings', 'nonce', false);
    if (!$valid) {
        return;
    }
    check_ajax_referer('save-settings', 'nonce', 0);
    check_ajax_referer('save-settings', 'nonce', $stop);
    check_ajax_referer('save-settings', 'nonce', stop: false);
    check_ajax_referer(...$args, false, false);
    $checker->check_ajax_referer('save-settings', 'nonce', false);
    Other\check_ajax_referer('save-settings', 'nonce', false);
    check_ajax_referer('save-settings', 'nonce', false) || wp_die();
    (\CHECK_AJAX_REFERER('save-settings', 'nonce', /* optional */ (FALSE)));
    @check_ajax_referer('save-settings', 'nonce', false);
}
"#;
    assert_eq!(
        replay(&[(path, source)]),
        [(path.into(), 19), (path.into(), 20)]
    );
}

#[test]
fn avoids_matching_same_named_functions_and_function_aliases() {
    let local = "wp-content/plugins/example/local.php";
    let local_source = r#"<?php
namespace Example;
function check_ajax_referer($action, $query_arg, $stop) {}
check_ajax_referer('save-settings', 'nonce', false);
\check_ajax_referer('save-settings', 'nonce', false);
"#;
    let imported = "wp-content/plugins/example/imported.php";
    let imported_source = r#"<?php
namespace Example;
use function Other\validate as check_ajax_referer;
check_ajax_referer('save-settings', 'nonce', false);
\check_ajax_referer('save-settings', 'nonce', false);
"#;
    let grouped = "wp-content/plugins/example/grouped.php";
    let grouped_source = r#"<?php
namespace Example;
use Other\{function check_ajax_referer};
check_ajax_referer('save-settings', 'nonce', false);
\check_ajax_referer('save-settings', 'nonce', false);
"#;
    assert_eq!(
        replay(&[
            (local, local_source),
            (imported, imported_source),
            (grouped, grouped_source),
        ]),
        [(local.into(), 5), (imported.into(), 5), (grouped.into(), 5)]
    );
}
