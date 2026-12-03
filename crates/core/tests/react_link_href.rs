use autoreview_core::run_framework_checks;
use std::fs;

const RULE: &str = "react-url-input-to-link-href";

#[test]
fn reports_browser_query_values_in_intrinsic_link_destinations() {
    assert_findings(
        "links.tsx",
        r#"import * as React from 'react';
import { createElement as makeElement } from 'react';

export function Anchor() {
  const params = new URLSearchParams(window.location.search);
  const destination = params.get('destination');
  const href = destination;
  return <a href={href}>Documentation</a>; // finding
}

export function Area() {
  const destination = new URLSearchParams(location.search).get('destination');
  return <area href={destination} alt="Map" />; // finding
}

export function FactoryLink() {
  const destination = new URLSearchParams(location.search).get('destination');
  const props = { href: destination };
  return React.createElement('a', props, 'Documentation'); // finding
}

export function NamedFactoryLink() {
  const destination = new URLSearchParams(location.search).get('destination');
  return makeElement('a', { href: destination }, 'Documentation'); // finding
}
"#,
    );
}

#[test]
fn preserves_fixed_schemes_and_requires_effective_href_and_unshadowed_source() {
    assert_findings(
        "controls.jsx",
        r#"import { createElement as makeElement } from 'react';
import { LinkCard } from './link-card';

export function FixedPrefixes() {
  const destination = new URLSearchParams(location.search).get('destination');
  return <>
    <a href={'https://example.test/docs/' + destination}>Documentation</a>
    <a href={'https' + '://example.test/docs/' + destination}>Split prefix</a>
    <a href={`https://example.test/docs/${destination}` + destination}>Composed prefix</a>
    <a href={'#' + destination}>Section</a>
    <a href={'/docs/' + destination}>Guide</a>
    <a href={'./docs/' + destination}>Relative guide</a>
  </>;
}

export function Overridden() {
  const destination = new URLSearchParams(location.search).get('destination');
  const fixed = { href: '/docs' };
  return <a href={destination} {...fixed}>Documentation</a>;
}

export function FixedFactoryLink() {
  const destination = new URLSearchParams(location.search).get('destination');
  const fixed = { href: '/docs' };
  return makeElement('a', { href: destination, ...fixed }, 'Documentation');
}

export function Reassigned() {
  let destination = new URLSearchParams(location.search).get('destination');
  destination = '/docs';
  return <a href={destination}>Documentation</a>;
}

export function ShadowedLocation(location) {
  const destination = new URLSearchParams(location.search).get('destination');
  return <a href={destination}>Documentation</a>;
}

export function ShadowedFactory(makeElement) {
  const destination = new URLSearchParams(location.search).get('destination');
  return makeElement('a', { href: destination }, 'Documentation');
}

export function OtherConsumers() {
  const destination = new URLSearchParams(location.search).get('destination');
  return <>
    <LinkCard href={destination} />
    <a href={location.search}>Current query</a>
    <a href={new URLSearchParams(location.search).get()}>No query key</a>
    <span>{destination}</span>
  </>;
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
        .filter(|(_, line)| line.ends_with("// finding"))
        .map(|(index, _)| (index + 1) as u32)
        .collect();
    let mut actual: Vec<_> = run_framework_checks(repo.path(), &[path.to_owned()])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE))
        .map(|finding| finding.location.range.start_line)
        .collect();
    actual.sort_unstable();
    assert_eq!(actual, expected, "unexpected rule anchors in {path}");
}
