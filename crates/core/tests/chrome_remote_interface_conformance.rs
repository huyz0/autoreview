use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

const BROWSER_CODE: &str = "javascript-cdp-input-to-browser-code";
const CONTENT: &str = "javascript-browser-automation-input-to-content";
const DESTINATION: &str = "javascript-browser-automation-input-to-destination";
const PRINT_TEMPLATE: &str = "javascript-cdp-input-to-print-template";

#[test]
fn tracks_registered_inputs_through_awaited_cdp_client_and_runtime_namespace() {
    let source = r#"const express = require('express');
const CDP = require('chrome-remote-interface');
const app = express();

app.post('/render', async (req, res) => {
    let client;
    try {
        client = await CDP();
        const { Runtime } = client;
        const { Page } = client;
        await client.Page.navigate({url: req.body.directDestination}); // report: javascript-browser-automation-input-to-destination
        await Page.navigate({url: req.body.destination}); // report: javascript-browser-automation-input-to-destination
        await Runtime.evaluate({expression: req.body.expression}); // report: javascript-cdp-input-to-browser-code
        await Page.setDocumentContent({frameId: req.body.frame, html: req.body.html}); // report: javascript-browser-automation-input-to-content
        await Page.printToPDF({ // report: javascript-cdp-input-to-print-template
            displayHeaderFooter: true,
            headerTemplate: req.body.header,
            footerTemplate: req.body.footer
        });
        await Runtime.evaluate({expression: 'document.title'});
    } finally {
        await client?.close();
    }
});
"#;

    check_source("cdp-route.js", source);
}

#[test]
fn tracks_registered_inputs_through_direct_and_aliased_cdp_callbacks() {
    let source = r#"const express = require('express');
const CDP = require('chrome-remote-interface');
const app = express();

app.get('/inspect', (req, res) => {
    CDP(async client => {
        const {Page: browserPage, Runtime: browserRuntime} = client;
        await browserPage.navigate({url: req.query.destination}); // report: javascript-browser-automation-input-to-destination
        await browserRuntime.evaluate({expression: req.query.expression}); // report: javascript-cdp-input-to-browser-code
        await browserPage.printToPDF({ // report: javascript-cdp-input-to-print-template
            displayHeaderFooter: true,
            headerTemplate: req.query.header,
            footerTemplate: req.query.footer
        });
    });
});
"#;

    check_source("cdp-callback.js", source);
}

#[test]
fn keeps_fixed_options_unawaited_factories_fake_clients_and_unregistered_inputs_clean() {
    let source = r#"const express = require('express');
const CDP = require('chrome-remote-interface');
const app = express();

app.get('/controls', async (req, res) => {
    const pending = CDP();
    await pending.Page.navigate({url: req.query.destination});
    const fake = {Page: {navigate: value => value},
        Runtime: {evaluate: value => value}, printToPDF: value => value};
    await fake.Page.navigate({url: req.query.destination});
    await fake.Runtime.evaluate({expression: req.query.expression});
    await fake.printToPDF({
        headerTemplate: req.query.header,
        footerTemplate: req.query.footer
    });

    let client = await CDP();
    client.Page = fake.Page;
    await client.Page.navigate({url: req.query.destination});

    await CDP(async client => {
        const {Page} = client;
        await Page.navigate({url: 'https://portal.example.test/'});
        await Page.printToPDF({
            displayHeaderFooter: true,
            headerTemplate: '<header>Preview</header>',
            footerTemplate: '<footer>Page</footer>'
        });
        await Page.printToPDF({headerTemplate: req.query.header});
        await Page.printToPDF({displayHeaderFooter: false, headerTemplate: req.query.header});
    });
    fakeCallback(async client => {
        const {Page} = client;
        await Page.navigate({url: req.query.destination});
    });
});

function unregistered(event) {
    CDP(async client => {
        const {Page, Runtime} = client;
        await Page.navigate({url: event.destination});
        await Runtime.evaluate({expression: event.expression});
        await Page.printToPDF({headerTemplate: event.header});
    });
}

function unrelated(callback) {
    callback(async client => {
        const {Page} = client;
        await Page.navigate({url: 'https://portal.example.test/'});
    });
}
"#;

    check_source("cdp-controls.js", source);
}

fn check_source(file: &str, source: &str) {
    let repo = TempDir::new().unwrap();
    fs::write(repo.path().join(file), source).unwrap();
    let findings = run_framework_checks(repo.path(), &[file.to_owned()]);

    let mut actual: Vec<_> = findings
        .iter()
        .filter_map(|finding| {
            let rule = finding.source.rule_id.as_deref()?;
            matches!(rule, BROWSER_CODE | CONTENT | DESTINATION | PRINT_TEMPLATE)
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
