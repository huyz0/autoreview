use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

const RULE: &str = "javascript-browser-automation-input-to-destination";

#[test]
fn reports_registered_express_destinations_used_by_playwright_goto() {
    let source = r#"const express = require('express');
const {chromium} = require('playwright');
const app = express();

app.get('/preview', async (req) => {
    const browser = await chromium.launch();
    const page = await browser.newPage();
    const destination = req.query.destination;
    await page.goto(destination); // report: request destination
});
"#;

    check_source("playwright-goto.js", source);
}

#[test]
fn reports_registered_lambda_destinations_used_by_puppeteer_frame_goto() {
    let source = r#"const puppeteer = require('puppeteer');

exports.handler = async function preview(event) {
    const browser = await puppeteer.launch();
    const page = await browser.newPage();
    const frame = page.mainFrame();
    const destination = event.destination;
    await frame.goto(destination); // report: lambda frame destination
};
"#;

    check_source("puppeteer-frame-goto.js", source);
}

#[test]
fn distinguishes_dynamic_origins_from_fixed_hosts_and_unproven_receivers() {
    let source = r#"const express = require('express');
const {chromium} = require('playwright');
const app = express();

app.get('/dynamic-origin', async (req) => {
    const browser = await chromium.launch();
    const page = await browser.newPage();
    const origin = req.query.origin;
    await page.goto(`https://${origin}.example.test/docs`); // report: dynamic origin
});

app.get('/fixed-origin-path', async (req) => {
    const browser = await chromium.launch();
    const page = await browser.newPage();
    await page.goto(`https://portal.example.test/docs/${req.query.section}`);
});

app.get('/allowlisted', async (req) => {
    const browser = await chromium.launch();
    const page = await browser.newPage();
    const destinations = {
        guide: 'https://docs.example.test/guide',
        status: 'https://status.example.test/overview'
    };
    const destination = destinations[req.query.destination];
    await page.goto(destination);
});

async function unregistered(event) {
    const browser = await chromium.launch();
    const page = await browser.newPage();
    await page.goto(event.destination);
}

app.get('/lookalike', async (req) => {
    const page = {goto: async (value) => value};
    await page.goto(req.query.destination);
});

app.get('/pending-page', async (req) => {
    const browser = await chromium.launch();
    const page = browser.newPage();
    await page.goto(req.query.destination);
});
"#;

    check_source("navigation-controls.js", source);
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
