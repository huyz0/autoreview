use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

#[test]
fn express_libxml_checks_effective_entity_substitution_in_bound_routes() {
    let source = r#"const express = require('express');
const xml = require('libxmljs');
const xml2 = require('libxmljs2');
const app = express();

function legacy(req) {
    const input = req.body.xml; // source
    return xml.parseXml(input, {noent: true, replaceEntities: false}); // report: named handler
}
app.post('/legacy', legacy); // registration

app.post('/modern-option', (req) => {
    return xml.parseXml(req.body.xml, {replaceEntities: true}); // report: modern option
});
app.post('/legacy-override', (req) => {
    return xml.parseXml(req.body.xml, {replaceEntities: true, noent: false});
});
app.post('/no-network', (req) => {
    return xml2.parseXml(req.body.xml, {noent: true, nonet: true}); // report: independent noent
});
app.post('/nonet-only', (req) => {
    return xml2.parseXml(req.body.xml, {noent: false, nonet: true, replaceEntities: true});
});
app.post('/overridden', (req) => {
    return xml2.parseXml(req.body.xml, {noent: true, noent: false});
});
app.post('/fixed-document', (req) => {
    return xml2.parseXml('<note />', {noent: true});
});
app.post('/local-parser', (req) => {
    const local = {parseXml: (document, options) => document};
    return local.parseXml(req.body.xml, {noent: true});
});
app.post('/changed-flags', (req) => {
    const flags = [2];
    flags[0] = 0;
    return xml.parseXml(req.body.xml, {flags});
});
app.post('/unreachable', (req) => {
    return;
    xml.parseXml(req.body.xml, {noent: true});
});
app.post('/legacy-upload', (req) => {
    const options = {noent: true};
    return xml.parseXmlString(req.files.note.data.toString('utf8'), options); // report: decoded upload
});

function unused(req) {
    return xml2.parseXml(req.body.xml, {noent: true});
}
"#;

    let findings = check_source(
        "routes.js",
        source,
        "express-request-to-libxml-entity-expansion",
    );
    let named_sink = anchor(source, "// report: named handler");
    let finding = findings
        .iter()
        .find(|finding| finding.location.range.start_line == named_sink)
        .unwrap();
    let related = finding.related_locations.as_deref().unwrap_or_default();
    for marker in ["// source", "// registration"] {
        let line = anchor(source, marker);
        assert!(
            related
                .iter()
                .any(|location| location.path == "routes.js" && location.range.start_line == line),
            "missing {marker} evidence: {finding:#?}"
        );
    }
}

#[test]
fn node_vm_libxml_requires_literal_source_and_a_bound_parser() {
    let source = r#"const vm = require('node:vm');
const xml = require('libxmljs2');
const sandbox = vm.createContext({xml});

vm.runInContext('xml.parseXml("<note />", {noent: true, nonet: true})', sandbox); // report: literal VM code
vm.runInContext('xml.parseXml("<note />", {noent: false})', sandbox);
vm.runInContext('xml.parseXml("<note />", {noent: true, noent: false})', sandbox);

const local = {parseXml: (document, options) => document};
const localSandbox = vm.createContext({xml: local});
vm.runInContext('xml.parseXml("<note />", {noent: true})', localSandbox);

const modified = vm.createContext({xml});
Object.assign(modified, {xml: local});
vm.runInContext('xml.parseXml("<note />", {noent: true})', modified);
vm.runInNewContext('this.xml = local; xml.parseXml("<note />", {noent: true})', {xml, local});
vm.runInNewContext('Object.assign(xml, {parseXml: local}); xml.parseXml("<note />", {noent: true})', {xml, local});

function render(script) {
    return vm.runInContext(script, sandbox);
}
"#;

    check_source("vm.js", source, "node-libxml-entity-expansion-in-vm");
}

fn check_source(file: &str, source: &str, rule: &str) -> Vec<autoreview_schema::AgentFinding> {
    let repo = TempDir::new().unwrap();
    fs::write(repo.path().join(file), source).unwrap();
    let findings: Vec<_> = run_framework_checks(repo.path(), &[file.to_owned()])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(rule))
        .collect();
    let mut actual: Vec<_> = findings
        .iter()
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
    findings
}

fn anchor(source: &str, marker: &str) -> u32 {
    let index = source
        .lines()
        .position(|line| line.contains(marker))
        .unwrap();
    index as u32 + 1
}
