use std::fs;

use autoreview_core::run_framework_checks;

const SANDBOX: &str = "express-request-to-sandbox-program";
const VM2: &str = "express-request-to-vm2-program";

#[test]
fn detects_request_input_in_resolved_sandbox_program_slots() {
    let source = r#"const express = require('express');
const Sandbox = require('sandbox');
const { VM, NodeVM, VMScript } = require('vm2');
const app = express();

function calculate(req, res) {
  const sandbox = new Sandbox();
  const program = req.query.expression;
  sandbox.run(program, (result) => res.json(result)); // sandbox
}
app.get('/calculation', calculate);

app.post('/formula', (req, res) => {
  const vm = new VM();
  const expression = req.body.expression;
  const program = expression;
  res.json(vm.run(program)); // vm2
});

app.post('/node-formula', (req, res) => {
  const vm = new NodeVM();
  res.json(vm.run(req.body.expression, 'calculation.js')); // vm2
});

app.post('/prepare-formula', ({ body }, res) => {
  const program = new VMScript(body.expression); // vm2
  res.json({ prepared: Boolean(program) });
});

app.post('/run-prepared', (req, res) => {
  const program = new VMScript(req.body.expression); // vm2
  const prepared = program;
  const node = new NodeVM();
  res.json(node.run(prepared)); // vm2
});
"#;
    assert_findings("routes.cjs", source);
}

#[test]
fn leaves_fixed_programs_options_and_other_receivers_clean() {
    let source = r#"import express from 'express';
import Sandbox from 'sandbox';
import { VM, NodeVM, VMScript } from 'vm2';
import { VM as LocalVM, VMScript as LocalScript } from './lookalike.js';
const app = express();

app.post('/fixed', (req, res) => {
  const sandbox = new Sandbox();
  const vm = new VM({ sandbox: { values: req.body } });
  const node = new NodeVM({ sandbox: { values: req.body } });
  const compiled = new VMScript('1 + 1', { filename: 'arithmetic.js' });
  const fixedResult = vm.run(compiled);
  const count = node.run('module.exports = values.count');
  return sandbox.run('1 + 1', (result) =>
    res.json({ result, fixedResult, count, name: req.query.name }));
});

app.post('/options', (req, res) => {
  const vm = new VM(req.body.options);
  const node = new NodeVM(req.body.options);
  res.json({ vm: Boolean(vm), node: Boolean(node) });
});

app.post('/different-api', (req, res) => {
  const vm = new LocalVM();
  const compiled = new LocalScript(req.body.expression);
  res.json({ result: vm.run(req.body.expression), compiled: Boolean(compiled) });
});

app.post('/local-methods', (req, res) => {
  const sandbox = new Sandbox();
  const vm = new VM();
  sandbox.run = (program) => String(program);
  vm.run = (program) => String(program);
  res.json({ sandbox: sandbox.run(req.body.expression), vm: vm.run(req.body.expression) });
});

function unused(req) {
  const vm = new NodeVM();
  return vm.run(req.body.expression);
}
"#;
    assert_findings("controls.js", source);
}

fn assert_findings(path: &str, source: &str) {
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join(path), source).unwrap();
    let mut expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let rule = match line.rsplit_once(" // ")?.1 {
                "sandbox" => SANDBOX,
                "vm2" => VM2,
                _ => return None,
            };
            Some((index as u32 + 1, rule.to_owned()))
        })
        .collect();
    let mut actual: Vec<_> = run_framework_checks(repo.path(), &[path.to_owned()])
        .into_iter()
        .filter_map(|finding| {
            let rule = finding.source.rule_id?;
            matches!(rule.as_str(), SANDBOX | VM2)
                .then_some((finding.location.range.start_line, rule))
        })
        .collect();
    expected.sort_unstable();
    actual.sort_unstable();
    assert_eq!(actual, expected, "{path}");
}

#[test]
fn replaced_vm_prototype_does_not_prove_a_program_sink() {
    assert_findings(
        "prototype.js",
        r#"import express from 'express';
import { VM } from 'vm2';
const app = express();
VM.prototype.run = (value) => String(value);
app.get('/catalog', (req, res) => {
  const instance = new VM();
  res.send(instance.run(req.query.expression));
});
"#,
    );
}
