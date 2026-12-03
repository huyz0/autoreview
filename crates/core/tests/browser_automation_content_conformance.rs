use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

const PLAYWRIGHT: &str = "javascript-browser-automation-input-to-content";
const PUPPETEER: &str = "javascript-browser-automation-input-to-content";

#[test]
fn reports_registered_request_and_lambda_input_rendered_by_playwright() {
    let source = r#"const express = require('express');
const {chromium} = require('playwright');
const app = express();

app.post('/preview', async (req) => {
    const browser = await chromium.launch();
    const page = await browser.newPage();
    const markup = req.body.markup;
    await page.setContent(markup); // report: playwright request content

    await page.setContent('<main>Preview</main>');
    const impostor = {setContent: async (value) => value};
    await impostor.setContent(req.body.markup);

    const pendingPage = browser.newPage();
    await pendingPage.setContent(req.body.markup);
});
"#;

    check_source("playwright-content.js", source, PLAYWRIGHT);
}

#[test]
fn reports_registered_lambda_input_rendered_by_puppeteer() {
    let source = r#"const puppeteer = require('puppeteer');

exports.handler = async function preview(event) {
    const browser = await puppeteer.launch();
    const page = await browser.newPage();
    const markup = event.markup;
    await page.setContent(markup); // report: puppeteer lambda content

    await page.setContent('<main>Preview</main>');
    const impostor = {setContent: async (value) => value};
    await impostor.setContent(event.markup);

    const pendingPage = browser.newPage();
    await pendingPage.setContent(event.markup);
};
"#;

    check_source("puppeteer-content.js", source, PUPPETEER);
}

#[test]
fn keeps_unregistered_helpers_unawaited_calls_and_unproven_sources_clean() {
    let source = r#"const {chromium} = require('playwright');

async function preview(page, markup) {
    await page.setContent(markup);
}

async function caller(event) {
    const browser = await chromium.launch();
    const page = await browser.newPage();
    preview(page, event.markup);
    await page.setContent(event.markup);
}

function unrelated(markup) {
    const page = {setContent: async (value) => value};
    page.setContent(markup);
}
"#;

    check_source("unregistered-content.js", source, PLAYWRIGHT);
}

fn check_source(file: &str, source: &str, rule: &str) {
    let repo = TempDir::new().unwrap();
    fs::write(repo.path().join(file), source).unwrap();
    let findings = run_framework_checks(repo.path(), &[file.to_owned()]);

    let mut actual: Vec<_> = findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(rule))
        .map(|finding| finding.location.range.start_line)
        .collect();
    actual.sort_unstable();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains("// report:"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    assert_eq!(actual, expected, "{findings:#?}");
}
