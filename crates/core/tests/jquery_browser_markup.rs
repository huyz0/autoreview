use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

const RULE: &str = "web-jquery-url-input-to-markup";

#[test]
fn follows_browser_url_values_into_resolved_jquery_markup_sinks() {
    let source = r#"
const $ = require('jquery');

function queryMarkup() {
  const value = new URLSearchParams(window.location.search).get('label');
  $('#preview').html(value); // report: html argument
  $('#preview').append(value); // report: append argument
}

function decodedHashMarkup() {
  const value = decodeURIComponent(window.location.hash);
  $('#preview').prepend(value); // report: prepend argument
  $('#preview').wrap(`<section>${value}</section>`); // report: wrap argument
}

function markupConstructor() {
  const value = new URLSearchParams(location.search).get('label');
  const item = $(`<li>${value}</li>`); // report: parse before insertion
  $('#preview').append(item);
  $(value); // report: the query value can select the markup branch
  $('#preview-' + value).addClass('selected');
}
"#;
    assert_rule_lines("jquery-markup.js", source, &[6, 7, 12, 13, 18, 20]);
}

#[test]
fn recognizes_default_import_global_jquery_and_canonical_iife_aliases() {
    let imported = r#"
import $ from 'jquery';

const value = decodeURIComponent(window.location.hash);
$('.preview').html(value); // report: default import
"#;
    assert_rule_lines("jquery-import.ts", imported, &[5]);

    let global = r#"
const value = new URLSearchParams(window.location.search).get('label');
window.jQuery('.preview').append(value); // report: canonical global
"#;
    assert_rule_lines("jquery-global.js", global, &[3]);

    let iife = r#"
const jQuery = require('jquery');
(function ($) {
  const value = window.location.hash;
  $('.preview').prepend(value); // report: canonical IIFE argument
})(jQuery);
"#;
    assert_rule_lines("jquery-iife.js", iife, &[5]);
}

#[test]
fn keeps_getters_text_fixed_markup_sanitized_values_and_opaque_helpers_clean() {
    let source = r#"
const $ = require('jquery');
const value = new URLSearchParams(window.location.search).get('label');

$('#preview').html();
const currentMarkup = $('#preview').html();
$('#preview').text(value);
$('#preview').html('<p>Fixed preview</p>');
$('#preview').wrap('<section class="preview"></section>');
$('#preview').html(DOMPurify.sanitize(value));
$('#preview').html(preparePreview(value));
"#;
    assert_rule_lines("jquery-controls.js", source, &[]);
}

#[test]
fn distinguishes_markup_sinks_from_selectors_and_unrelated_dollar_bindings() {
    let source = r#"
const $ = require('jquery');
const hash = window.location.hash;

$('#card-' + hash).addClass('selected');
$(hash).addClass('selected');
$('.preview').wrap(hash);

function unrelatedDollar($) {
  const value = window.location.hash;
  $('.preview').html(value);
}

const lookalike = value => ({ html: value => value });
lookalike(window.location.hash).html(window.location.hash);
"#;
    assert_rule_lines("jquery-lookalikes.js", source, &[]);
}

#[test]
fn reports_jquery_global_eval_as_dynamic_code() {
    let source = r#"const $ = require('jquery');
const input = new URLSearchParams(location.search).get('script');
$.globalEval(input);
$.globalEval('console.log("Preview")', { nonce: input });
$.globalEval('<p>' + input + '</p>');
const unrelated = {globalEval: text => text};
unrelated.globalEval(input);
"#;
    let repo = TempDir::new().unwrap();
    fs::write(repo.path().join("jquery-eval.js"), source).unwrap();
    let findings = run_framework_checks(repo.path(), &["jquery-eval.js".into()]);
    let actual: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("javascript-browser-url-to-dynamic-code")
        })
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(actual, [3]);
}

#[test]
fn ignores_replaced_jquery_static_methods() {
    let source = r#"const input = new URLSearchParams(location.search).get('payload');
const jq = window.jQuery;
jq.parseHTML = text => text;
jq.globalEval = text => text;
window.jQuery.parseHTML(input);
window.jQuery.globalEval(input);
"#;
    let repo = TempDir::new().unwrap();
    fs::write(repo.path().join("jquery-replaced.js"), source).unwrap();
    let findings = run_framework_checks(repo.path(), &["jquery-replaced.js".into()]);
    assert!(findings.iter().all(|finding| {
        !matches!(
            finding.source.rule_id.as_deref(),
            Some(RULE | "javascript-browser-url-to-dynamic-code")
        )
    }));
}

fn assert_rule_lines(file: &str, source: &str, expected: &[u32]) {
    let repo = TempDir::new().unwrap();
    fs::write(repo.path().join(file), source).unwrap();
    let mut actual: Vec<_> = run_framework_checks(repo.path(), &[file.to_owned()])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE))
        .map(|finding| finding.location.range.start_line)
        .collect();
    actual.sort_unstable();
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(
        actual, expected,
        "unexpected jQuery markup findings in {file}"
    );
}
