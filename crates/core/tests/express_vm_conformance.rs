use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

#[test]
fn express_vm_tracks_code_in_registered_routes() {
    let source = r#"import express from 'express';
import vm from 'node:vm';
import {runInNewContext as runNamed} from 'node:vm';

const app = (express());
const context = vm.createContext({});

function execute(req) {
    const script = req.body.code; // source
    return vm.runInContext(script, context); // report: named route
}
const registered = execute;
app.post('/execute', registered); // registration

const routed = app;
routed.post('/construct', (req) => {
    return new vm.Script(req.body.code); // report: constructor
});

app.post('/named-import', (req) => {
    return runNamed(req.body.code, {}); // report: named import
});

app.post('/context-only', (req) => {
    return vm.runInNewContext('value', {value: req.body.code});
});
app.post('/already-contextified', (req) => {
    const sandbox = vm.createContext({value: req.body.code});
    return vm.runInContext('value', sandbox);
});
app.post('/contextified-in-place', (req) => {
    const sandbox = {};
    vm.createContext(sandbox);
    return vm.runInContext(req.body.code, sandbox); // report: in-place context
});
app.post('/invalid-context', (req) => {
    const sandbox = {};
    return vm.runInContext(req.body.code, sandbox);
});
app.post('/invalid-parameters', (req) => {
    const params = [1];
    return vm.compileFunction(req.body.code, params);
});
app.post('/shadowed', (req) => {
    const vm = {runInNewContext: (script) => script};
    return vm.runInNewContext(req.body.code, {});
});
app.post('/computed', (req) => {
    return vm[req.query.method](req.body.code, {});
});
app.post('/spread', (req) => {
    const args = [req.body.code, {}];
    return vm.runInNewContext(...args);
});

const local = {post: (path, handler) => handler};
local.post('/local', (req) => vm.runInNewContext(req.body.code, {}));
"#;
    let replaced = r#"const express = require('express');
const vm = require('node:vm');
const app = express();
const alias = vm;
alias.runInNewContext = (script) => script;

app.post('/replaced', (req) => (vm.runInNewContext)(req.body.code, {}));
"#;

    let repo = TempDir::new().unwrap();
    let file = "routes.js";
    let replaced_file = "replaced.js";
    fs::write(repo.path().join(file), source).unwrap();
    fs::write(repo.path().join(replaced_file), replaced).unwrap();
    let findings = run_framework_checks(repo.path(), &[file.to_owned(), replaced_file.to_owned()]);

    let named_sink = anchor(source, "// report: named route");
    let mut actual = Vec::new();
    for finding in findings.iter().filter(|finding| {
        finding.source.rule_id.as_deref() == Some("express-request-to-node-vm-code")
    }) {
        assert_eq!(finding.location.path, file, "{finding:#?}");
        let line = finding.location.range.start_line;
        actual.push(line);
        if line == named_sink {
            let related = finding.related_locations.as_deref().unwrap_or_default();
            for marker in ["// source", "// registration"] {
                let line = anchor(source, marker);
                assert!(
                    related
                        .iter()
                        .any(|location| location.path == file && location.range.start_line == line),
                    "missing {marker} evidence: {finding:#?}"
                );
            }
        }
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

fn anchor(source: &str, marker: &str) -> u32 {
    let index = source
        .lines()
        .position(|line| line.contains(marker))
        .unwrap();
    index as u32 + 1
}
