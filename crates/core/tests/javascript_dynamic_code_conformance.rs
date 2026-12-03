use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

const LAMBDA_RULE: &str = "javascript-lambda-event-to-dynamic-code";
const BROWSER_RULE: &str = "javascript-browser-url-to-dynamic-code";

#[test]
fn lambda_dynamic_code_requires_the_exported_event_handler() {
    let common_js = r#"function execute(event) {
    const program = event.body;
    eval(program); // report: bare eval
    Function('value', program); // report: Function call
    const run = (0, eval);
    run(program); // report: indirect eval
    setTimeout(program, 0);
    setInterval(program, 0);
    Function('value', 'return value')(program);
}
const exported = execute;
exports.handler = exported;

function unused(event) {
    eval(event.body);
}
"#;
    let esm = r#"function execute(event) {
    new Function(event.body); // report: Function constructor
    {
        const Function = function local(value) { return value; };
        new Function(event.body);
    }
}
export {execute as handler};
"#;

    check_source("handler.cjs", common_js, LAMBDA_RULE);
    check_source("handler.mjs", esm, LAMBDA_RULE);
}

#[test]
fn browser_dynamic_code_tracks_url_data_into_code_positions() {
    let source = r#"const address = window.location;
const parsed = new URL(address.href);
const parameters = new URLSearchParams(parsed.search);
const program = parameters.get('snippet');

eval(program); // report: bare eval
window.eval(program); // report: window eval
Function('value', program); // report: Function call
new Function(program); // report: Function constructor
setTimeout(program, 0); // report: string timeout
window.setInterval(program, 0); // report: string interval
new Function(location.hash, 'return 0'); // report: parsed parameter syntax

const reset = new URLSearchParams(location.search);
const alias = reset;
alias.set('snippet', 'void 0');
eval(reset.get('snippet'));

setTimeout((value) => String(value), 0, program);
window.setInterval((value) => String(value), 0, program);
setTimeout('void 0', 0);
Function('value', 'return value')(program);

function shadowedSinks(eval, Function, setTimeout) {
    eval(program);
    new Function(program);
    setTimeout(program, 0);
}

function shadowedWindow(window) {
    window.eval(program);
}

function shadowedLocation(location) {
    eval(location.hash);
}
"#;

    check_source("browser.js", source, BROWSER_RULE);
    check_source(
        "replaced-browser.js",
        r#"const host = window;
host.eval = (value) => value;
window.eval(location.hash);
Object.defineProperty(window, 'Function', {value: (value) => value});
Function(location.hash);
"#,
        BROWSER_RULE,
    );
    check_source(
        "replaced-query.js",
        r#"const host = window;
host.URLSearchParams = FakeQuery;
window.eval(new URLSearchParams(location.search).get('snippet'));
"#,
        BROWSER_RULE,
    );
}

fn check_source(file: &str, source: &str, rule: &str) {
    let repo = TempDir::new().unwrap();
    fs::write(repo.path().join(file), source).unwrap();
    let findings = run_framework_checks(repo.path(), &[file.to_owned()]);
    let mut actual: Vec<_> = findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(rule))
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
}
