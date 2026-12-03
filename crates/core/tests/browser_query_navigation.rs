use autoreview_core::run_framework_checks;
use std::fs;

const RULE: &str = "web-browser-query-to-navigation";

#[test]
fn reports_query_values_used_as_browser_navigation_destinations() {
    assert_findings(
        "navigation.ts",
        r#"
function direct() {
  const destination = new URLSearchParams(window.location.search).get('next');
  window.location.href = destination; // finding
}

function aliased() {
  const params = new URLSearchParams(location.search);
  const selected = params.get('next');
  const destination = selected;
  location.href = destination; // finding
}

function assigned() {
  const destination = new URLSearchParams(window.location.search).get('next');
  window.location.assign(destination); // finding
}

function replaced() {
  const params = new URLSearchParams(location.search);
  const destination = params.get('next');
  location.replace(destination); // finding
}

function fixedPrefixAndDynamicHost() {
  const destination = new URLSearchParams(location.search).get('next');
  window.location.href = `https://${destination}.example.test/docs/`; // finding
}

function aliasedLocation() {
  const browserLocation = window.location;
  const url = new URL(window.location.href);
  browserLocation['assign'](url.searchParams.get('next')); // finding
}

function slashOnly() {
  const destination = new URLSearchParams(location.search).get('next');
  location.replace('/' + destination); // finding
}
"#,
    );
}

#[test]
fn keeps_fixed_hosts_relative_routes_shadowed_apis_and_parameters_clean() {
    assert_findings(
        "navigation-controls.ts",
        r#"
function fixedHostWithSlash() {
  const destination = new URLSearchParams(location.search).get('next');
  window.location.href = 'https://portal.example.test/docs/' + destination;
}

function fixedHostWithQueryAndHash() {
  const destination = new URLSearchParams(location.search).get('next');
  location.assign(`https://portal.example.test/search?q=${destination}#results`);
}

function fixedRelativeRoute() {
  const destination = new URLSearchParams(location.search).get('next');
  location.replace('/docs/' + destination);
}

function shadowedLocation(location: { href: string }) {
  const destination = new URLSearchParams(location.search).get('next');
  location.href = destination;
}

function shadowedUrlSearchParams(URLSearchParams: new (value: string) => { get(key: string): string }) {
  const destination = new URLSearchParams(location.search).get('next');
  window.location.href = destination;
}

function benignParameter(destination: string) {
  window.location.href = destination;
}

function replacedMethod() {
  const browserLocation = window.location;
  browserLocation.assign = callback;
  browserLocation.assign(new URLSearchParams(location.search).get('next'));
}
"#,
    );
}

#[test]
fn follows_file_level_query_values_until_their_binding_is_overwritten() {
    assert_findings(
        "legacy-navigation.js",
        r#"var destination = new URLSearchParams(location.search).get('next');
function navigate() {
  location.href = destination; // finding
}
"#,
    );
    assert_findings(
        "changed-navigation.js",
        r#"var destination = new URLSearchParams(location.search).get('next');
var rewritten = new URLSearchParams(location.search).get('other');
var reflected = new URLSearchParams(location.search).get('another');
destination = '/docs';
window.rewritten = '/docs';
Object.defineProperty(window, 'reflected', { value: '/docs' });
function navigate() {
  location.href = destination;
  location.href = rewritten;
  location.href = reflected;
}
"#,
    );
}

#[test]
fn follows_one_hop_query_arguments_through_resolved_navigation_helpers() {
    assert_findings(
        "navigation-helpers.ts",
        r#"
function navigateNamed(destination: string) {
  window.location.href = destination; // finding
}

const navigateArrow = (destination: string): void => {
  window.location.assign(destination); // finding
};

const navigateAlias = navigateNamed;

function callers() {
  const destination = new URLSearchParams(location.search).get('next');
  navigateAlias(destination);
  navigateArrow(destination);
  mutatesParameter(destination);
  defersNavigation(destination);
}

function unusedHelper(destination: string) {
  window.location.href = destination;
}

function fixedArgument() {
  fixedOnly('/docs');
}

function fixedOnly(destination: string) {
  window.location.href = destination;
}

function fixedOrigin(destination: string) {
  window.location.href = 'https://portal.example.test/docs/' + destination;
}

function queryToFixedOrigin() {
  const destination = new URLSearchParams(location.search).get('next');
  fixedOrigin(destination);
  fixedOnly('https://portal.example.test/docs/' + destination);
}

function shadowedTarget(destination: string) {
  window.location.href = destination;
}

function shadowedCallee(shadowedTarget: (destination: string) => void) {
  const destination = new URLSearchParams(location.search).get('next');
  shadowedTarget(destination);
}

function mutatesParameter(destination: string) {
  destination = '/docs';
  window.location.href = destination;
}

function defersNavigation(destination: string) {
  return () => window.location.assign(destination);
}

function unreachableCall() {
  if (false) {
    unreachableTarget(new URLSearchParams(location.search).get('next'));
  }
}

function unreachableTarget(destination: string) {
  window.location.href = destination;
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
