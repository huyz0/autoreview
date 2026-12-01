use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

#[test]
fn express_request_body_to_html_requires_html_response_context() {
    let source = r#"import express from 'express';
const app = express();

app.get('/greeting', (req, res) => {
    res.type('html').send('<p>Hello ' + req.query.name + '</p>'); // report: express-request-to-html-response
});

app.get('/plain-text', (req, res) => {
    res.type('text/plain').send('<p>Hello ' + req.query.name + '</p>');
});

app.get('/json', (req, res) => {
    res.json({ greeting: req.query.name });
});

app.get('/overwritten', (req, res) => {
    let body = '<p>Hello ' + req.query.name + '</p>';
    body = '<p>Fixed greeting</p>';
    res.send(body);
});
"#;

    let repo = TempDir::new().unwrap();
    let file = "routes.js";
    fs::write(repo.path().join(file), source).unwrap();
    let findings = run_framework_checks(repo.path(), &[file.to_owned()]);

    let actual: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("express-request-to-html-response")
        })
        .map(|finding| finding.location.range.start_line)
        .collect();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains("// report: express-request-to-html-response"))
        .map(|(index, _)| index as u32 + 1)
        .collect();

    assert_eq!(actual, expected, "{findings:#?}");
}
