use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

const CONTENT: &str = "javascript-browser-automation-input-to-content";
const DESTINATION: &str = "javascript-browser-automation-input-to-destination";
const BROWSER_CODE: &str = "javascript-phantom-input-to-browser-code";

#[test]
fn tracks_registered_express_values_into_phantom_browser_operations() {
    let source = r#"const express = require('express');
const phantom = require('phantom');
const app = express();

app.post('/preview', async (req, res) => {
    const instance = await phantom.create();
    const page = await instance.createPage();
    const markup = req.body.markup;
    await page.property('content', markup); // report: javascript-browser-automation-input-to-content
    await page.setContent(req.body.markup); // report: javascript-browser-automation-input-to-content
    await page.openUrl(req.body.destination); // report: javascript-browser-automation-input-to-destination
    await page.open(req.body.destination); // report: javascript-browser-automation-input-to-destination
    await page.evaluateJavaScript(req.body.program); // report: javascript-phantom-input-to-browser-code
});
"#;

    check_source("phantom-route.js", source);
}

#[test]
fn keeps_literals_getters_unrelated_receivers_and_pending_instances_clean() {
    let source = r#"const express = require('express');
const phantom = require('phantom');
const app = express();

app.post('/controls', async req => {
    const instance = await phantom.create();
    const page = await instance.createPage();
    await page.property('content', '<main>Preview</main>');
    await page.setContent('<main>Preview</main>');
    await page.openUrl('https://portal.example.test/docs');
    await page.open('https://portal.example.test/docs');
    await page.evaluateJavaScript('return document.title');
    await page.property('content');
    await page.property('other', req.body.markup);

    const unrelated = {property: (name, value) => value, setContent: value => value,
        openUrl: value => value, open: value => value, evaluateJavaScript: value => value};
    unrelated.property('content', req.body.markup);
    unrelated.setContent(req.body.markup);
    unrelated.openUrl(req.body.destination);
    unrelated.open(req.body.destination);
    unrelated.evaluateJavaScript(req.body.program);

    const pendingInstance = phantom.create();
    const pendingPage = await pendingInstance.createPage();
    await pendingPage.setContent(req.body.markup);
    const unawaitedPage = instance.createPage();
    await unawaitedPage.setContent(req.body.markup);
});
"#;

    check_source("phantom-controls.js", source);
}

#[test]
fn does_not_treat_an_unregistered_helper_parameter_as_request_data() {
    let source = r#"const phantom = require('phantom');

async function render(page, markup, destination, program) {
    await page.property('content', markup);
    await page.setContent(markup);
    await page.openUrl(destination);
    await page.open(destination);
    await page.evaluateJavaScript(program);
}
"#;

    check_source("phantom-helper.js", source);
}

fn check_source(file: &str, source: &str) {
    let repo = TempDir::new().unwrap();
    fs::write(repo.path().join(file), source).unwrap();
    let findings = run_framework_checks(repo.path(), &[file.to_owned()]);

    let mut actual: Vec<_> = findings
        .iter()
        .filter_map(|finding| {
            let rule = finding.source.rule_id.as_deref()?;
            matches!(rule, CONTENT | DESTINATION | BROWSER_CODE)
                .then_some((finding.location.range.start_line, rule.to_owned()))
        })
        .collect();
    actual.sort_unstable();
    let mut expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let rule = line.split_once("// report: ")?.1.trim();
            Some((index as u32 + 1, rule.to_owned()))
        })
        .collect();
    expected.sort_unstable();
    assert_eq!(actual, expected, "{findings:#?}");
}
