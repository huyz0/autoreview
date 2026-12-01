use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

#[test]
fn express_node_filesystem_checks_path_arguments_in_registered_handlers() {
    let routes = r#"const express = require('express');
const fs = require('node:fs');
const path = require('node:path');
const { readFile: readPromiseFile } = require('node:fs/promises');
const app = express();

function readReport(req) {
    const filename = path.join('reports', req.params.name); // source
    return fs.readFileSync(filename); // report: named handler
}
app.get('/reports/:name', readReport); // registration

app.post('/reports', (req) => {
    fs.writeFileSync(req.query.output, 'example text'); // report: write path
    fs.writeFileSync('reports/fixed.txt', req.body.text);
    fs.openSync(req.query.input, 'r'); // report: open path
    fs.openSync('reports/fixed.txt', req.query.flags);
    fs.copyFileSync(req.query.input, 'reports/copy.txt'); // report: copy source
    fs.copyFileSync('reports/fixed.txt', req.query.output); // report: copy destination
    fs.readFileSync('reports/fixed.txt');
    fs.readFile(req.query.input, 'utf8');
    return readPromiseFile(req.query.input); // report: promise read path
});

app.get('/stream', (req) => {
    fs.createReadStream(req.query.input, {fd: 0, autoClose: false});
    fs.createWriteStream(req.query.input, {fs: localFilesystem});
    fs.createReadStream(req.query.input, {windowsHandle: handle});
    fs.createReadStream(req.query.input, {'f\u0064': 0});
    fs.createReadStream(req.query.input, {fd: undefined}); // report: default descriptor
    return fs.createReadStream(req.query.input); // report: stream path
});

app.get('/allowed', (req) => {
    const filename = req.query.input;
    if (filename !== 'reports/one.txt' && filename !== 'reports/two.txt') return;
    return fs.readFileSync(filename);
});

app.get('/nested-promise', (req) =>
    fs.promises.readFile(req.query.input)); // report: fs.promises path

app.get('/batch', (req) => {
    const files = req.body.names; // batch source
    for (let index = 0; index < files.length; index++) {
        const filename = path.resolve('reports', files[index]);
        fs.readFileSync(filename); // report: indexed filename
    }
});

app.get('/local-reader', (req) => {
    const local = {readFileSync: (filename) => filename};
    return local.readFileSync(req.query.input);
});

function unused(req) {
    return fs.readFileSync(req.query.input);
}
"#;
    let overwritten = r#"const express = require('express');
const fs = require('node:fs');
const app = express();
const alias = fs;
const separate = require('fs');
alias.readFileSync = (filename) => filename;

app.get('/overwritten', (req) => (fs.readFileSync)(req.query.input));
app.get('/cached-require', (req) => separate.readFileSync(req.query.input));
app.get('/inline-require', (req) => require('node:fs').readFileSync(req.query.input));
"#;
    let overwritten_path = r#"import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
const app = express();
const builder = path;
builder.join = () => 'reports/fixed.txt';

app.get('/overwritten-path', (req) => fs.readFileSync((path.join)('reports', req.query.input)));
"#;

    let repo = TempDir::new().unwrap();
    let file = "routes.js";
    let overwritten_file = "overwritten.js";
    let overwritten_path_file = "overwritten-path.js";
    fs::write(repo.path().join(file), routes).unwrap();
    fs::write(repo.path().join(overwritten_file), overwritten).unwrap();
    fs::write(repo.path().join(overwritten_path_file), overwritten_path).unwrap();
    let findings = run_framework_checks(
        repo.path(),
        &[
            file.to_owned(),
            overwritten_file.to_owned(),
            overwritten_path_file.to_owned(),
        ],
    );

    let named_sink = anchor(routes, "// report: named handler");
    let mut actual = Vec::new();
    for finding in findings.iter().filter(|finding| {
        finding.source.rule_id.as_deref() == Some("express-request-to-node-filesystem-path")
    }) {
        assert_eq!(finding.location.path, file, "{finding:#?}");
        assert_eq!(
            finding.meta.as_ref().unwrap()["cwe"],
            serde_json::json!(["CWE-73"])
        );
        let line = finding.location.range.start_line;
        actual.push(line);
        if line == named_sink {
            let related = finding.related_locations.as_deref().unwrap_or_default();
            for marker in ["// source", "// registration"] {
                let evidence_line = anchor(routes, marker);
                assert!(
                    related.iter().any(|location| {
                        location.path == file && location.range.start_line == evidence_line
                    }),
                    "missing {marker} evidence: {finding:#?}"
                );
            }
        }
        if line == anchor(routes, "// report: indexed filename") {
            let evidence_line = anchor(routes, "// batch source");
            assert!(
                finding
                    .related_locations
                    .as_deref()
                    .is_some_and(
                        |related| related.iter().any(|location| location.path == file
                            && location.range.start_line == evidence_line)
                    ),
                "missing original request source: {finding:#?}"
            );
        }
    }
    actual.sort_unstable();
    let expected: Vec<_> = routes
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains("// report:"))
        .map(|(index, _)| index as u32 + 1)
        .collect();

    assert_eq!(actual, expected, "{findings:#?}");
}

fn anchor(source: &str, marker: &str) -> u32 {
    let index = source
        .lines()
        .position(|line| line.contains(marker))
        .unwrap();
    index as u32 + 1
}
