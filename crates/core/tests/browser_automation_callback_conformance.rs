use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

const RULE: &str = "javascript-browser-automation-input-to-callback-fetch";

#[test]
fn reports_registered_playwright_data_used_by_browser_fetch_callback() {
    let source = r#"const express = require('express');
const {chromium} = require('playwright');
const app = express();

app.post('/preview', async (req) => {
    const browser = await chromium.launch();
    const page = await browser.newPage();
    const destination = req.body.destination;
    await page.evaluate((value) => { // report: request value reaches browser fetch
        const selected = value;
        const target = selected;
        return fetch(target);
    }, destination);
});
"#;

    check_source("playwright-callback.js", source);
}

#[test]
fn reports_registered_puppeteer_lambda_data_used_by_browser_fetch_callback() {
    let source = r#"const puppeteer = require('puppeteer');

exports.handler = async function preview(event) {
    const browser = await puppeteer.launch();
    const page = await browser.newPage();
    const destination = event.destination;
    const fetchPreview = (title, value) => {
        const selected = value;
        return fetch(selected);
    };
    await page.evaluateHandle(fetchPreview, 'Preview', destination); // report: lambda value reaches browser fetch
};
"#;

    check_source("puppeteer-callback.js", source);
}

#[test]
fn keeps_generic_data_arguments_and_unproven_callbacks_clean() {
    let source = r#"const express = require('express');
const {chromium} = require('playwright');
const app = express();

app.post('/controls', async (req) => {
    const browser = await chromium.launch();
    const page = await browser.newPage();
    const destination = req.body.destination;

    await page.evaluate((value) => console.log(value), destination);
    await page.evaluate((value) => fetch(value), 'https://portal.example.test/docs');
    await page.evaluate((value) => { const ignored = value; return 1; }, destination);
    await page.evaluate((value) => {
        value = 'https://portal.example.test/docs';
        return fetch(value);
    }, destination);
    await page.evaluate((value) => {
        const fetch = input => input;
        return fetch(value);
    }, destination);
    await page.evaluate((value) => {
        window.fetch = input => input;
        return fetch(value);
    }, destination);
    await page.evaluate((value) => {
        const nested = () => fetch(value);
        return 1;
    }, destination);
    await page.evaluate(value => false ? fetch(value) : 1, destination);
    if (false) {
        await page.evaluate(value => fetch(value), destination);
    }
    await page.evaluate(value => {
        if (value !== 'https://portal.example.test/docs') return;
        return fetch(value);
    }, destination);
    await page.evaluate(value => {
        if (!['https://portal.example.test/docs'].includes(value)) return;
        return fetch(value);
    }, destination);

    const other = {evaluate: async callback => callback(destination)};
    await other.evaluate((value) => fetch(value), destination);
});

async function unregistered(event) {
    const browser = await chromium.launch();
    const page = await browser.newPage();
    await page.evaluate((value) => fetch(value), event.destination);
}
"#;

    check_source("callback-controls.js", source);
}

#[test]
fn keeps_fixed_url_prefixes_clean_even_when_callback_fetches() {
    let source = r#"const express = require('express');
const {chromium} = require('playwright');
const app = express();

app.post('/fixed-origin', async (req) => {
    const browser = await chromium.launch();
    const page = await browser.newPage();
    await page.evaluate((path) => fetch('https://portal.example.test/docs/' + path), req.body.path);
});
"#;

    check_source("fixed-origin-callback.js", source);
}

fn check_source(file: &str, source: &str) {
    let repo = TempDir::new().unwrap();
    fs::write(repo.path().join(file), source).unwrap();
    let findings = run_framework_checks(repo.path(), &[file.to_owned()]);

    let mut actual: Vec<_> = findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE))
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
