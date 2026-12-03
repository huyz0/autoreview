use autoreview_core::run_framework_checks;
use std::fs;

const RULE: &str = "express-request-to-module-loading";

#[test]
fn traces_module_specifiers_from_bound_express_handlers() {
    assert_findings(
        r#"const express = require('express');
const app = express();

function loadRequested(req, res) {
  const selected = req.query.module;
  const specifier = selected;
  const loaded = require(specifier); // finding
  res.json({ loaded: Boolean(loaded) });
}
app.get('/catalog', loadRequested);

app.post('/catalog', ({ body }, res) => {
  const specifier = body.module;
  const loaded = require(specifier); // finding
  res.json({ loaded: Boolean(loaded) });
});
"#,
    );
}

#[test]
fn preserves_fixed_allowlisted_shadowed_and_unbound_controls() {
    assert_findings(
        r#"const express = require('express');
const app = express();
const fixedModule = './catalog/default.cjs';

app.get('/fixed', (req, res) => {
  const selected = require(fixedModule);
  res.json({ loaded: Boolean(selected), requestId: req.query.id });
});

app.get('/allowlisted', (req, res) => {
  const specifier = req.query.module;
  const approved = ['./catalog/default.cjs', './catalog/summary.cjs'];
  if (!approved.includes(specifier)) return res.sendStatus(400);
  const loaded = require(specifier);
  res.json({ loaded: Boolean(loaded) });
});

app.get('/local', (req, res) => {
  const require = (name) => ({ label: name });
  res.json(require(req.query.module));
});

function unregistered(req, res) {
  const selected = require(req.query.module);
  res.json({ loaded: Boolean(selected) });
}
"#,
    );
}

#[test]
fn an_explicit_es_module_has_no_ambient_commonjs_loader() {
    assert_file_findings(
        "routes.mjs",
        r#"import express from 'express';
const app = express();
app.get('/catalog', (req, res) => {
  const selected = require(req.query.module);
  res.json({ loaded: Boolean(selected) });
});
"#,
    );
}

fn assert_findings(source: &str) {
    assert_file_findings("routes.cjs", source);
}

fn assert_file_findings(path: &str, source: &str) {
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join(path), source).unwrap();

    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("// finding"))
        .map(|(index, _)| (index + 1) as u32)
        .collect();
    let mut actual: Vec<_> = run_framework_checks(repo.path(), &[path.to_owned()])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE))
        .map(|finding| finding.location.range.start_line)
        .collect();
    actual.sort_unstable();
    assert_eq!(actual, expected);
}
