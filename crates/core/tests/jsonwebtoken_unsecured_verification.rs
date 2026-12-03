use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

const RULE: &str = "node-jsonwebtoken-unsecured-verification";

#[test]
fn reports_none_allowlist_with_statically_falsy_verification_keys() {
    let source = r#"const jwt = require('jsonwebtoken');
const {verify: verifyToken} = require('jsonwebtoken');
const empty = '';
const missing = undefined;
const policy = {algorithms: ['none']};

jwt.verify(token, '', {algorithms: ['RS256', 'none']}); // report
jwt.verify(token, null, {algorithms: ['none']}); // report
jwt.verify(token, void 0, {algorithms: ['none']}); // report
jwt.verify(token, empty, {algorithms: ['none']}); // report
jwt.verify(token, missing, {algorithms: ['none']}); // report
verifyToken(token, false, {algorithms: ['none']}); // report
jwt.verify(token, 0, policy); // report
"#;

    check_source("verify.js", source);
}

#[test]
fn keeps_signed_algorithms_truthy_or_opaque_keys_and_changed_apis_clean() {
    let source = r#"const jwt = require('jsonwebtoken');
const runtimeKey = configuredKey;
const options = {algorithms: ['RS256', 'HS256']};

jwt.verify(token, '', {algorithms: ['RS256', 'HS256']});
jwt.verify(token, '', options);
jwt.verify(token, 'configured-verifier-key', {algorithms: ['none']});
jwt.verify(token, runtimeKey, {algorithms: ['none']});
jwt.verify(token, 0, {algorithms: ['RS256']});
jwt.verify(token, false, {algorithms: ['RS256']});
jwt.verify(token, '', {algorithms: ['RS256', dynamicAlgorithm]});
jwt.verify(token, '', {algorithms: [...configuredAlgorithms]});

const overwritten = require('jsonwebtoken');
overwritten.verify = customVerify;
overwritten.verify(token, '', {algorithms: ['none']});

function local(jwt) {
  jwt.verify(token, '', {algorithms: ['none']});
}
"#;

    check_source("controls.js", source);
}

#[test]
fn follows_stable_api_aliases_and_option_rebinding_only_to_effective_values() {
    let source = r#"const jsonwebtoken = require('jsonwebtoken');
const jwt = jsonwebtoken;
const allowed = {algorithms: ['none']};
let options = allowed;
options = {algorithms: ['RS256']};

jwt.verify(token, '', allowed);
jwt.verify(token, '', options);
"#;

    check_source("aliases.js", source);
}

fn check_source(file: &str, source: &str) {
    let repo = TempDir::new().unwrap();
    fs::write(repo.path().join(file), source).unwrap();
    let findings = run_framework_checks(repo.path(), &[file.to_owned()]);

    let mut actual: Vec<_> = findings
        .iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE))
        .map(|finding| finding.location.range.start_line)
        .collect();
    actual.sort_unstable();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.trim_end().ends_with("// report"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    assert_eq!(actual, expected, "{findings:#?}");
}
