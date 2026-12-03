use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

#[test]
fn express_send_file_tracks_filename_and_root_without_flagging_unrelated_options() {
    let source = r#"import express from 'express';
import path from 'node:path';

const app = express();
const fixedRoot = '/srv/app/reports';

app.get('/by-name/:file', (req, res) => {
    res.sendFile(path.join(fixedRoot, req.params.file)); // report: express-request-to-file-response
});

app.get('/by-root', (req, res) => {
    res.sendFile('fixed.pdf', { root: req.query.root }); // report: express-request-to-file-response
});

app.get('/fixed-absolute', (req, res) => {
    res.sendFile('/srv/app/reports/fixed.pdf');
});

app.get('/fixed-relative', (req, res) => {
    res.sendFile('fixed.pdf', { root: fixedRoot });
});

app.get('/wrong-response', (req, res) => {
    const otherResponse = makeResponse();
    otherResponse.sendFile(path.join(fixedRoot, req.params.file));
});

app.get('/unrelated-option', (req, res) => {
    res.sendFile('fixed.pdf', { root: fixedRoot, headers: req.query.headers });
});
"#;

    let repo = TempDir::new().unwrap();
    let file = "routes.js";
    fs::write(repo.path().join(file), source).unwrap();
    let findings = run_framework_checks(repo.path(), &[file.to_owned()]);

    let actual: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("express-request-to-file-response")
        })
        .map(|finding| finding.location.range.start_line)
        .collect();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains("// report: express-request-to-file-response"))
        .map(|(index, _)| index as u32 + 1)
        .collect();

    assert_eq!(actual, expected, "{findings:#?}");
}
