use std::collections::BTreeMap;

use autoreview_core::run_framework_checks;

fn check(source: &str, expected: &[(&str, &[usize])]) {
    let repo = tempfile::tempdir().unwrap();
    let path = "app.tsx";
    std::fs::write(repo.path().join(path), source).unwrap();
    let mut actual = BTreeMap::<String, Vec<usize>>::new();
    for finding in run_framework_checks(repo.path(), &[path.into()]) {
        let id = finding.source.rule_id.unwrap();
        if expected.iter().any(|(rule, _)| *rule == id) {
            actual
                .entry(id)
                .or_default()
                .push(finding.location.range.start_line as usize);
        }
    }
    for (rule, expected) in expected {
        let mut lines = actual.remove(*rule).unwrap_or_default();
        lines.sort_unstable();
        assert_eq!(&lines, expected, "{rule}\n{source}");
    }
}

#[test]
fn effect_checks_resolve_hooks_and_distinguish_setup_from_cleanup() {
    check(
        r#"import React from 'react';
import * as Hooks from 'react';
import {useEffect as effect, useLayoutEffect as layout, useInsertionEffect as insert} from 'react';
const load = async () => { await read(); };
effect(load);
React.useEffect(async () => { await read(); });
Hooks.useLayoutEffect(async function () {});
layout(() => 1);
insert(function () { return null; });
effect(() => ({dispose() {}}));
effect(() => { void load(); return () => disconnect(); });
effect(() => async () => { await close(); });
effect(() => getDisposer());
function shadow(effect) { effect(async () => {}); }
function replace() { const load = () => {}; effect(load); }
import {useEffect as other} from 'other';
other(async () => {});
"#,
        &[
            ("react-effect-async-setup", &[4, 6, 7]),
            ("react-effect-non-function-cleanup", &[8, 9, 10]),
        ],
    );
}

#[test]
fn observers_require_local_ownership_and_proven_observation() {
    check(
        r#"import {useEffect as effect} from 'react';
effect(() => {
  const observer = new ResizeObserver(() => {});
  const alias = observer;
  alias.observe(node);
});
effect(() => {
  const observer = new window.IntersectionObserver(entries => visit(entries));
  observer.observe(node);
  return () => log();
});
effect(() => {
  const observer = new MutationObserver(() => {});
  observer.observe(node, settings);
  const alias = observer;
  return () => alias.disconnect();
});
effect(() => {
  const observer = new ResizeObserver(() => {});
  observer.observe(node);
  transfer(observer);
});
effect(() => {
  const observer = new ResizeObserver((entries, self) => self.disconnect());
  observer.observe(node);
});
effect(() => {
  const observer = new ResizeObserver(otherCallback);
  observer.observe(node);
});
effect(() => {
  const observer = new ResizeObserver(() => {});
  observer.observe(node);
  return () => observer.unobserve(node);
});
effect(() => {
  const observer = new ResizeObserver(() => {});
});
effect(() => {
  const observer = new ResizeObserver(() => {});
  return;
  observer.observe(node);
});
function wrapped(ResizeObserver) {
  effect(() => {
    const observer = new ResizeObserver(() => {});
    observer.observe(node);
  });
}
effect(() => {
  const observer = new ResizeObserver(() => observer.disconnect());
  observer.observe(node);
});
effect(() => {
  const observer = new ResizeObserver(() => alias.disconnect());
  const alias = observer;
  observer.observe(node);
});
"#,
        &[("react-effect-observer-not-disconnected", &[5, 9])],
    );
}

#[test]
fn root_lifecycle_requires_a_resolved_unmounted_immutable_root() {
    check(
        r#"import {createRoot as mount, hydrateRoot} from 'react-dom/client';
import * as DOM from 'react-dom/client';
function first() {
  const root = mount(container);
  root.unmount();
  root.render(<App />);
}
function second() {
  const root = DOM.hydrateRoot(container, <App />);
  root.unmount();
  root.render(<App />);
}
function clean() {
  const old = hydrateRoot(container, <App />);
  old.unmount();
  const next = mount(container);
  next.render(<App />);
}
function replaced() {
  const root = mount(container);
  root.unmount = fake;
  root.unmount();
  root.render(<App />);
}
function shadow(mount) {
  const root = mount(container);
  root.unmount();
  root.render(<App />);
}
"#,
        &[("react-dom-render-after-root-unmount", &[6, 11])],
    );
}

#[test]
fn async_testing_queries_resolve_screen_within_and_named_imports() {
    check(
        r#"import {screen as ui, waitFor as retry, waitForElementToBeRemoved, within, findByText as find} from '@testing-library/react';
import * as RTL from '@testing-library/react';
test('case', async () => {
  ui.findByRole('status');
  retry(assertion);
  void waitForElementToBeRemoved(spinner);
  find(container, 'Ready');
  const dialogs = within(pane);
  dialogs.findAllByRole('dialog');
  RTL.screen.findByText('Ready');
  within(pane).findByText('Ready');
  await ui.findByRole('status');
  retry(assertion).catch(fail);
  const saved = find(container, 'Ready');
  await saved;
  ui.getByRole('status');
  within(pane).getByText('Ready');
  function shadow(ui) { ui.findByRole('status'); }
  function wrap(retry) { retry(assertion); }
  return retry(assertion);
});
"#,
        &[(
            "testing-library-unobserved-async-query",
            &[4, 5, 6, 7, 9, 10, 11],
        )],
    );
}
