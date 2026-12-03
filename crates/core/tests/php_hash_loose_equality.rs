use autoreview_core::run_framework_checks;
use autoreview_test_support::init_repo;

fn matches(source: &str) -> Vec<u32> {
    let path = "src/hash.php";
    let repo = init_repo(&[(path, source)]);
    let mut lines = run_framework_checks(repo.path(), &[path.into()])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some("md5-loose-equality"))
        .map(|finding| finding.location.range.start_line)
        .collect::<Vec<_>>();
    lines.sort_unstable();
    lines
}

#[test]
fn reports_loose_comparison_of_known_hash_calls_and_stable_local_hashes() {
    let source = r#"<?php
if (md5('record') == '0') {}
if (0 == md5_file('record.txt')) {}
if (hash('sha256', 'record') != hash_file('sha256', 'record.txt')) {}
$digest = hash('sha256', 'record');
if ($digest == $expected) {}
if ($expected <> $digest) {}
"#;
    assert_eq!(matches(source), [2, 3, 4, 6]);
}

#[test]
fn keeps_strict_checks_and_unproven_values_clean() {
    let source = r#"<?php
if (md5('record') === '0') {}
if (md5('record') !== $expected) {}
if (strlen($digest) == $length) {}
if ($unknown == $expected) {}
$digest = hash('sha256', 'record');
$digest = $unknown;
if ($digest == $expected) {}
function md5($value) { return $value; }
if (md5('record') == '0') {}
if (md5() == '0') {}
if (hash('sha256') == '0') {}
if (hash_hmac('sha256', 'record') == '0') {}
if (md5(...) == '0') {}
"#;
    assert!(matches(source).is_empty());
}
#[test]
fn keeps_local_hash_comparison_quiet_after_any_intervening_use() {
    let source = r#"<?php
$unsetValue = hash('sha256', 'record');
unset($unsetValue);
if ($unsetValue == $expected) {}
$referenced = hash('sha256', 'record');
$alias =& $referenced;
if ($referenced == $expected) {}
$passed = hash('sha256', 'record');
consume($passed);
if ($passed == $expected) {}
$byReference = hash('sha256', 'record');
mutateByReference($byReference);
if ($byReference == $expected) {}
"#;
    assert!(matches(source).is_empty());
}

#[test]
fn keeps_shadowed_and_imported_hash_lookalikes_clean() {
    let source = r#"<?php
namespace local_hash;
function md5($value) { return $value; }
if (md5('record') == '0') {}
"#;
    assert!(matches(source).is_empty());
}
