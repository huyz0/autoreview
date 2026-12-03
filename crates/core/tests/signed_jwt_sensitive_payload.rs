use autoreview_core::run_framework_checks;
use std::fs;

const RULE: &str = "node-signed-jwt-sensitive-payload";

#[test]
fn reports_explicit_sensitive_fields_in_supported_signed_payloads() {
    assert_findings(
        "signed-payloads.js",
        r#"
const jwt = require('jsonwebtoken');
const { JWT } = require('jose');

const stableClaims = { passwordHash: account.passwordHash };
jwt.sign(stableClaims, signingKey); // finding

jwt.sign({ profile: { refreshToken: session.refreshToken } }, signingKey); // finding
JWT.sign({ accessToken: session.accessToken }, signingKey); // finding
jwt.sign({ credentials: { apiKey: account.apiKey } }, signingKey); // finding
jwt.sign({ password: account.password }, signingKey); // finding
const digest = account.passwordHash;
jwt.sign({ migration: digest }, signingKey); // finding
"#,
    );
}

#[test]
fn reports_modern_signjwt_only_at_the_terminal_sign_call() {
    assert_findings(
        "modern-signed-payloads.ts",
        r#"
import { SignJWT } from 'jose';

const claims = { refreshToken: session.refreshToken };
new SignJWT(claims).setProtectedHeader({ alg: 'HS256' }).sign(signingKey); // finding
new SignJWT({ profile: { passwordHash: account.passwordHash } }) // finding
  .setProtectedHeader({ alg: 'HS256' })
  .setIssuedAt()
  .sign(signingKey);
"#,
    );
}

#[test]
fn keeps_non_sensitive_or_unproven_payloads_and_shadowed_apis_clean() {
    assert_findings(
        "signed-payload-controls.js",
        r#"
const jwt = require('jsonwebtoken');
const { JWT } = require('jose');

jwt.sign({ sub: user.id, role: user.role }, signingKey);
jwt.sign({ active: user.passwordResetRequired }, signingKey);
JWT.sign({ sub: user.id, displayName: user.name }, signingKey);
jwt.sign(user, signingKey);
jwt.sign({ sub: user.id }, password);
jwt.sign({ password: null }, signingKey);
jwt.sign({ accessToken: '' }, signingKey);
jwt.sign({ refreshToken: void 0 }, signingKey);

const blankClaims = { password: '' };
jwt.sign(blankClaims, signingKey);
const nullableClaims = { refreshToken: null };
jwt.sign(nullableClaims, signingKey);

const overwrittenClaims = { password: account.password };
overwrittenClaims.password = null;
jwt.sign(overwrittenClaims, signingKey);

jwt.sign({ password: account.password, ...otherClaims }, signingKey);

const lookalike = { sign: (payload, key) => payload };
lookalike.sign({ password: account.password }, signingKey);
let replaceableJwt = require('jsonwebtoken');
replaceableJwt = lookalike;
replaceableJwt.sign({ accessToken: session.accessToken }, signingKey);

JWT.sign = lookalike.sign;
JWT.sign({ refreshToken: session.refreshToken }, signingKey);
"#,
    );
}

#[test]
fn requires_the_modern_signing_class_and_terminal_signature() {
    assert_findings(
        "modern-signed-payload-controls.ts",
        r#"
import { EncryptJWT, SignJWT } from 'jose';

new EncryptJWT({ password: account.password }).encrypt(encryptionKey);
new SignJWT({ password: account.password }).setProtectedHeader({ alg: 'HS256' });

const localSigner = (claims) => ({ setProtectedHeader: () => claims });
localSigner({ password: account.password }).setProtectedHeader({ alg: 'HS256' }).sign(signingKey);

function unrelated(SignJWT) {
    new SignJWT({ password: account.password }).setProtectedHeader({ alg: 'HS256' }).sign(signingKey);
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
