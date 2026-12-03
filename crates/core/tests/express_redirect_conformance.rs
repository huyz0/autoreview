use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

#[test]
fn express_external_redirect_tracks_query_input_and_respects_safe_controls() {
    let source = r#"import express from 'express';
const app = express();

app.get('/redirect', (req, res) => {
    res.redirect(req.query.destination); // report: express-request-to-external-redirect
});

app.get('/fixed-prefix', (req, res) => {
    res.redirect('https://accounts.example.invalid/reset/' + req.query.path);
});

app.get('/allowlisted', (req, res) => {
    const destination = req.query.destination;
    if (destination !== 'https://accounts.example.invalid/') return;
    res.redirect(destination);
});

app.get('/unrelated-response', (req, res) => {
    const otherResponse = { redirect: (value) => value };
    otherResponse.redirect(req.query.destination);
});

app.get('/non-redirect', (req, res) => {
    res.status(303).send(req.query.destination);
});
"#;

    let repo = TempDir::new().unwrap();
    let file = "routes.js";
    fs::write(repo.path().join(file), source).unwrap();
    let findings = run_framework_checks(repo.path(), &[file.to_owned()]);

    let actual: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("express-request-to-external-redirect")
        })
        .map(|finding| finding.location.range.start_line)
        .collect();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains("// report: express-request-to-external-redirect"))
        .map(|(index, _)| index as u32 + 1)
        .collect();

    assert_eq!(actual, expected, "{findings:#?}");
}
