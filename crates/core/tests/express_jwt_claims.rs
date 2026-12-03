use autoreview_core::run_framework_checks;
use std::fs;

const RULE: &str = "node-jsonwebtoken-unverified-auth-claims";

#[test]
fn reports_decoded_request_claims_used_for_registered_route_denials() {
    assert_findings(
        r#"const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();

app.post('/direct', (req, res) => {
  req.user = jwt.decode(req.body.token); // finding
});

app.post('/aliased', (req, res) => {
  const decoded = jwt.decode(req.body.token);
  const claims = decoded;
  if (claims.role !== 'staff') return res.sendStatus(401); // finding
});

app.post('/projected', (req, res) => {
  const role = jwt.decode(req.body.token).role;
  req.user = { role }; // finding
});
"#,
    );
}

#[test]
fn verification_must_cover_the_same_token_before_the_denial_decision() {
    assert_findings(
        r#"const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
const verificationKey = loadVerificationKey();

app.post('/different-token', (req, res) => {
  jwt.verify(req.body.otherToken, verificationKey);
  req.user = jwt.decode(req.body.token); // finding
});

app.post('/verification-after-decision', (req, res) => {
  const token = req.body.token;
  const claims = jwt.decode(token);
  if (!claims.role) return res.sendStatus(401); // finding
  jwt.verify(token, verificationKey);
});

app.post('/callback-verification-does-not-dominate', (req, res) => {
  const token = req.body.token;
  jwt.verify(token, verificationKey, (error, verified) => {
    if (error) return res.sendStatus(401);
    console.info(verified);
  });
  req.user = jwt.decode(token); // finding
});

app.post('/swallowed-verification-error', (req, res) => {
  const token = req.body.token;
  try {
    jwt.verify(token, verificationKey);
  } catch (error) {
    console.warn(error);
  }
  if (!jwt.decode(token).role) return res.status(403).end(); // finding
});

app.post('/two-tokens', (req, res) => {
  const first = req.body.token;
  const second = req.body.otherToken;
  jwt.verify(first, verificationKey);
  if (!jwt.decode(first).role || !jwt.decode(second).role) return res.sendStatus(403); // finding
});
"#,
    );
}

#[test]
fn ignores_diagnostics_verified_claims_lookalikes_and_unregistered_handlers() {
    assert_findings(
        r#"const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
const verificationKey = loadVerificationKey();

app.post('/same-token-verified', (req, res) => {
  const token = req.body.token;
  const sameToken = token;
  jwt.verify(sameToken, verificationKey);
  const claims = jwt.decode(token);
  req.user = claims;
  if (!req.user.enabled) return res.sendStatus(403);
});

app.post('/diagnostics-only', (req, res) => {
  const claims = jwt.decode(req.body.token);
  console.info(claims);
  return res.sendStatus(204);
});

app.post('/constant-decision', (req, res) => {
  if (true || jwt.decode(req.body.token).role) return res.sendStatus(403);
});

app.post('/verified-payload', (req, res) => {
  const verified = jwt.verify(req.body.token, verificationKey);
  req.auth = verified;
  if (!req.auth.role) return res.sendStatus(403);
});

app.post('/lookalike-decoder', (req, res) => {
  const fakeJwt = { decode: (value) => value };
  req.user = fakeJwt.decode(req.body.token);
  if (!req.user.enabled) return res.sendStatus(403);
});

app.post('/arbitrary-target', (req, res) => {
  const preview = { user: null };
  preview.user = jwt.decode(req.body.token);
  if (!preview.user.enabled) return res.sendStatus(403);
});

function unregistered(req, res) {
  req.user = jwt.decode(req.body.token);
  if (!req.user.enabled) return res.sendStatus(403);
}
"#,
    );
}

fn assert_findings(source: &str) {
    let repo = tempfile::tempdir().unwrap();
    let path = "routes.js";
    fs::write(repo.path().join(path), source).unwrap();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains("// finding"))
        .map(|(index, _)| (index + 1) as u32)
        .collect();
    let mut actual: Vec<_> = run_framework_checks(repo.path(), &[path.to_owned()])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE))
        .map(|finding| finding.location.range.start_line)
        .collect();
    actual.sort_unstable();
    assert_eq!(actual, expected, "unexpected findings for {path}");
}
