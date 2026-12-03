use autoreview_core::run_framework_checks;
use std::fs;

const RULE: &str = "javascript-notevil-nonliteral-program";

#[test]
fn resolves_commonjs_and_esm_calls_with_dynamic_program_text() {
    assert_findings(
        "common.cjs",
        r#"const evaluate = require('notevil');
function inspect(candidate) {
  return evaluate(candidate); // finding
}
const fixed = '1 + 1';
evaluate(fixed);
"#,
    );
    assert_findings(
        "module.js",
        r#"import evaluate from 'notevil';
import unrelated from './preview.js';
function inspect(candidate) {
  return evaluate(candidate); // finding
}
function shadowed(evaluate, candidate) {
  return evaluate(candidate);
}
unrelated(process.env.PREVIEW_TEXT);
"#,
    );
}

#[test]
fn resolves_evaluator_in_static_vm_programs() {
    assert_findings(
        "contexts.ts",
        r#"import vm = require('node:vm');
const evaluate = require('notevil');

function inline(candidate: string) {
  return vm.runInNewContext('evaluate(candidate)', { evaluate, candidate }); // finding
}

function adjacent(candidate: string) {
  const context = { evaluate, candidate };
  vm.createContext(context);
  // Context creation is the immediately preceding executable statement.
  return vm.runInContext('evaluate(candidate)', context); // finding
}
"#,
    );
    assert_findings(
        "inline.mjs",
        r#"import { runInNewContext } from 'node:vm';
import evaluate from 'notevil';
export function evaluatePreview(candidate) {
  return runInNewContext('evaluate(candidate)', { evaluate, candidate }); // finding
}
"#,
    );
}

#[test]
fn ignores_fixed_programs_and_contexts_with_unproven_evaluators() {
    assert_findings(
        "clean.cjs",
        r#"const vm = require('node:vm');
const evaluate = require('notevil');
const unrelated = require('./preview.js');

function fixed() {
  const context = { evaluate };
  vm.createContext(context);
  return vm.runInContext("evaluate('1 + 1')", context);
}

function otherEvaluator(candidate) {
  return vm.runInNewContext('evaluate(candidate)', { evaluate: unrelated, candidate });
}

function fixedContextData() {
  return vm.runInNewContext('evaluate(candidate)', { evaluate, candidate: '1 + 1' });
}

function unusedInnerFunction(candidate) {
  return vm.runInNewContext('function unused() { evaluate(candidate); }', { evaluate, candidate });
}

function skippedInnerBranch(candidate) {
  return vm.runInNewContext('if (false) evaluate(candidate)', { evaluate, candidate });
}

function compileOnly(candidate) {
  const context = vm.createContext({ evaluate, candidate });
  return vm.compileFunction('evaluate(candidate)', [], { parsingContext: context });
}

function innerShadow(candidate) {
  return vm.runInNewContext(
    'function evaluate(value) { return value; } evaluate(candidate)',
    { evaluate, candidate }
  );
}

function modifiedContext(candidate) {
  const context = { evaluate, candidate };
  context.evaluate = unrelated;
  vm.createContext(context);
  return vm.runInContext('evaluate(candidate)', context);
}

function foreignVm(vm, candidate) {
  return vm.runInNewContext('evaluate(candidate)', { evaluate, candidate });
}
"#,
    );
}

fn assert_findings(path: &str, source: &str) {
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join(path), source).unwrap();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| line.ends_with("// finding").then_some(index as u32 + 1))
        .collect();
    let mut actual: Vec<_> = run_framework_checks(repo.path(), &[path.to_owned()])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE))
        .map(|finding| finding.location.range.start_line)
        .collect();
    actual.sort_unstable();
    assert_eq!(actual, expected, "{path}");
}
