use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

const PLAYWRIGHT: &str = "javascript-playwright-input-to-browser-code";
const PUPPETEER: &str = "javascript-puppeteer-input-to-browser-code";

#[test]
fn playwright_tracks_script_slots_in_a_registered_express_handler() {
    let source = r#"const express = require('express');
const {chromium, firefox} = require('playwright');
const app = express();

async function preview(req) {
    const browser = await chromium.launch();
    const context = await browser.newContext();
    const page = await context.newPage();
    const active = page;
    const frame = active.mainFrame();
    const program = req.body.script;

    await active.evaluate(program); // report: page program
    await frame.evaluateHandle(program); // report: frame program
    await active.addInitScript(program); // report: page initialization program
    await context.addInitScript({path: 'fixtures/preload.js', content: program}); // report: effective content
    await context.addInitScript({content: program}, void 0); // report: undefined second argument
    const frames = active.frames();
    await frames[0].evaluate(program); // report: selected frame program

    await context.addInitScript({content: 'void 0', path: program});
    await context.addInitScript({path: program});
    await context.addInitScript({content: program}, 5);
    await context.addInitScript((value) => String(value), program);
    await active.evaluate((value) => String(value), program);
    await active.evaluate(program, 0, 0, 0);
    const pending = browser.newPage();
    await pending.evaluate(program);
    const unsupported = await firefox.connectOverCDP('local');
    const unsupportedPage = await unsupported.newPage();
    await unsupportedPage.evaluate(program);

    {
        const active = {evaluate: (value) => value};
        await active.evaluate(program);
    }
}

app.post('/preview', preview);
"#;

    check_source("routes.js", source, PLAYWRIGHT);

    check_source(
        "modified-collection.js",
        r#"const express = require('express');
const {chromium} = require('playwright');
const app = express();
app.post('/preview', async (req) => {
    const browser = await chromium.launch();
    const context = await browser.newContext();
    const pages = context.pages();
    pages['0'] = {evaluate: (value) => value};
    await pages[0].evaluate(req.body.script);
    const otherPages = context.pages();
    otherPages.splice(0, 1, {evaluate: (value) => value});
    await otherPages[0].evaluate(req.body.script);
});
"#,
        PLAYWRIGHT,
    );

    check_source(
        "modified-engine.js",
        r#"const express = require('express');
const {chromium: first} = require('playwright');
const {chromium: second} = require('playwright');
const app = express();
first.launch = localLaunch;
app.post('/preview', async (req) => {
    const browser = await second.launch();
    const page = await browser.newPage();
    await page.evaluate(req.body.script);
});
"#,
        PLAYWRIGHT,
    );
}

#[test]
fn puppeteer_tracks_script_slots_in_an_exported_lambda_handler() {
    let source = r#"const puppeteer = require('puppeteer');
const automation = puppeteer;

exports.handler = async function preview(event) {
    const browser = await automation.launch();
    const page = await browser.newPage();
    const main = page.mainFrame();
    const frame = main;
    const program = event.script;
    const fixed = (value) => String(value);

    await page.evaluate(program); // report: page program
    await frame.evaluateHandle(program); // report: frame program
    await page.evaluateOnNewDocument(program); // report: initialization program

    await page.evaluate(fixed, program);
    await page.evaluateOnNewDocument((value) => String(value), program);

    const overridden = await browser.newPage();
    const alias = overridden;
    alias.evaluate = (value) => value;
    await overridden.evaluate(program);
};
"#;

    check_source("handler.js", source, PUPPETEER);
}

fn check_source(file: &str, source: &str, rule: &str) {
    let repo = TempDir::new().unwrap();
    fs::write(repo.path().join(file), source).unwrap();
    let findings = run_framework_checks(repo.path(), &[file.to_owned()]);

    let mut actual = Vec::new();
    for finding in &findings {
        let Some(rule_id @ (PLAYWRIGHT | PUPPETEER)) = finding.source.rule_id.as_deref() else {
            continue;
        };
        assert_eq!(rule_id, rule, "{finding:#?}");
        actual.push(finding.location.range.start_line);
    }
    actual.sort_unstable();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains("// report:"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    assert_eq!(actual, expected, "{findings:#?}");
}
