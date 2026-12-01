use autoreview_core::run_framework_checks;

fn findings(source: &str) -> Vec<autoreview_schema::AgentFinding> {
    let repo = tempfile::tempdir().unwrap();
    let path = "View.tsx";
    std::fs::write(repo.path().join(path), source).unwrap();
    run_framework_checks(repo.path(), &[path.to_string()])
}

#[test]
fn interval_cleanup_tracks_aliases_and_all_cleanup_branches() {
    let findings = findings(
        r#"
import { useEffect as effect } from 'react';

effect(() => {
    const timer = setInterval(tick, 100);
    const alias = timer;
    return () => {
        if (enabled) clearInterval(alias);
        else clearInterval(timer);
    };
}, []);

effect(() => {
    const first = setInterval(tick, 100);
    const second = setInterval(tock, 200);
    return () => clearInterval(second);
}, []);

effect(() => {
    const timer = setInterval(tick, 100);
    return () => {
        if (stopEarly) return;
        clearInterval(timer);
    };
}, []);
"#,
    );
    assert_eq!(findings.len(), 2);
    assert!(findings.iter().all(|finding| {
        finding.source.rule_id.as_deref() == Some("react-use-effect-interval-not-cleared")
            && finding.meta.as_ref().unwrap()["subcategory"][0] == "frontend.effect-cleanup"
            && finding.related_locations.as_ref().unwrap()[0]
                .snippet
                .starts_with("setInterval")
    }));
}

#[test]
fn interval_cleanup_checks_setup_exits_and_declines_to_guess_about_helpers() {
    let findings = findings(
        r#"
import { useEffect } from 'react';

useEffect(() => {
    const id = setInterval(tick, 100);
    if (skip) return;
    return () => clearInterval(id);
}, []);

useEffect(() => {
    const id = setInterval(tick, 100);
    registerCleanup(id);
}, []);

useEffect(() => {
    const cleanup = () => clearInterval(id);
    const id = setInterval(tick, 100);
    return cleanup;
}, []);
"#,
    );
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].location.snippet, "return;");
}

#[test]
fn timer_checks_require_known_react_import_and_unshadowed_timer_functions() {
    for source in [
        r#"
import { useEffect } from 'other';
useEffect(() => { const id = setInterval(tick, 100); }, []);
"#,
        r#"
import { useEffect } from 'react';
function start(setInterval: () => string) {
    useEffect(() => { const id = setInterval(); }, []);
}
"#,
    ] {
        assert!(findings(source).is_empty());
    }
}

const LISTENER_RULE: &str = "react-use-effect-listener-not-removed";

fn listener_findings(source: &str) -> Vec<autoreview_schema::AgentFinding> {
    findings(source)
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(LISTENER_RULE))
        .collect()
}

#[test]
fn listener_cleanup_checks_each_matching_axis() {
    for (registration, removal) in [
        (
            "window.addEventListener('resize', handler)",
            "document.removeEventListener('resize', handler)",
        ),
        (
            "window.addEventListener('resize', handler)",
            "window.removeEventListener('scroll', handler)",
        ),
        (
            "window.addEventListener('resize', handler)",
            "window.removeEventListener('resize', other)",
        ),
        (
            "window.addEventListener('resize', handler, { capture: true })",
            "window.removeEventListener('resize', handler)",
        ),
        (
            "window.addEventListener('resize', handler)",
            "window.removeEventListener('resize', handler, true)",
        ),
        (
            "window.addEventListener('resize', handler, options)",
            "window.removeEventListener('resize', handler, false)",
        ),
        (
            "window.addEventListener('resize', () => {})",
            "window.removeEventListener('resize', () => {})",
        ),
    ] {
        let source = format!(
            r#"
import React from 'react';
React.useEffect(() => {{
    function handler() {{}}
    const other = () => {{}};
    const options = {{ capture: true }};
    {registration};
    return () => {removal};
}}, []);
"#
        );
        let matches = listener_findings(&source);
        assert_eq!(matches.len(), 1, "{source}");
        assert_eq!(matches[0].location.snippet, removal);
        assert_eq!(
            matches[0].related_locations.as_ref().unwrap()[0].snippet,
            registration
        );
        assert_eq!(
            matches[0].meta.as_ref().unwrap()["subcategory"][0],
            "frontend.effect-cleanup"
        );
    }
}

#[test]
fn listener_cleanup_follows_aliases_capture_defaults_and_distinct_registrations() {
    let source = r#"
import { useEffect as effect } from 'react';
effect(() => {
    const target = document;
    const event = 'keydown';
    const handler = () => {};
    const alias = handler;
    const opts = { capture: true, passive: true };
    const options = opts;
    target.addEventListener(event, handler, options);
    target.addEventListener(event, handler, { passive: true });
    return () => {
        document.removeEventListener('keydown', alias, { capture: true });
        target.removeEventListener(event, handler, false);
    };
}, []);
effect(() => {
    const target = document.getElementById('panel');
    if (!target) return;
    const callback = () => {};
    target.addEventListener('click', callback, true);
    const cleanup = () => target.removeEventListener('click', callback, { capture: true });
    return cleanup;
}, []);
effect(() => {
    const target = new EventTarget();
    const callback = () => {};
    target.addEventListener('click', callback);
    target.removeEventListener('click', callback);
}, []);
"#;
    assert!(listener_findings(source).is_empty());
}

#[test]
fn listener_cleanup_checks_reachable_setup_and_cleanup_paths() {
    let source = r#"
import * as React from 'react';
const enabled = Boolean(configured);
React.useEffect(() => {
    const cb = () => {};
    if (enabled) {
        window.addEventListener('valid', cb);
    }
    return () => {
        if (enabled) window.removeEventListener('valid', cb);
    };
}, []);
React.useEffect(() => {
    const cb = () => {};
    window.addEventListener('early', cb);
    if (enabled) return;
    return () => window.removeEventListener('early', cb);
}, []);
React.useEffect(() => {
    const cb = () => {};
    if (enabled) window.addEventListener('missing', cb);
}, []);
React.useEffect(() => {
    const cb = () => {};
    window.addEventListener('branched', cb);
    return () => {
        if (enabled) return;
        window.removeEventListener('branched', cb);
    };
}, []);
"#;
    let snippets: Vec<_> = listener_findings(source)
        .into_iter()
        .map(|f| f.location.snippet)
        .collect();
    assert_eq!(
        snippets,
        [
            "window.addEventListener('early', cb)",
            "window.addEventListener('missing', cb)",
            "window.addEventListener('branched', cb)",
        ]
    );
}

#[test]
fn listener_cleanup_declines_unresolved_receivers_and_options() {
    let source = r#"
import { useEffect } from 'react';
useEffect(() => {
    const handler = () => {};
    widget.addEventListener('change', handler);
}, []);
useEffect(() => {
    const controller = new AbortController();
    window.addEventListener('resize', update, { signal: controller.signal });
    return () => controller.abort();
}, []);
useEffect(() => {
    const options = { capture: true };
    window.addEventListener('resize', update, options);
    options.capture = false;
    return () => window.removeEventListener('resize', update, options);
}, []);
useEffect(() => {
    const handler = () => {};
    window.addEventListener('resize', handler);
    return () => dispose();
}, []);
function shadowed(window: SomeWidget) {
    useEffect(() => {
        window.addEventListener('resize', update);
    }, []);
}
"#;
    assert!(listener_findings(source).is_empty());
}
