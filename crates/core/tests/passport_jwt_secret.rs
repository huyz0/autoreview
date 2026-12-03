use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

const RULE: &str = "node-passport-jwt-hardcoded-secret";

#[test]
fn reports_stable_passport_jwt_strategies_with_static_symmetric_secrets() {
    let source = r#"const JwtStrategy = require('passport-jwt').Strategy;
const secret = 'fixture-passport-secret-never-echo';
const options = {secretOrKey: secret};
const stableOptions = options;

new JwtStrategy({secretOrKey: 'fixture-inline-secret-never-echo'}); // report
new JwtStrategy(stableOptions); // report

const {Strategy: ImportedStrategy} = require('passport-jwt');
const StrategyAlias = ImportedStrategy;
const aliasOptions = {secretOrKey: 'fixture-alias-secret-never-echo'};
new StrategyAlias(aliasOptions); // report

let FileStrategy = require('passport-jwt').Strategy;
function configure() {
  this.verificationKey = 'fixture-this-secret-never-echo';
  new FileStrategy({secretOrKey: this.verificationKey}); // report
}
"#;

    assert_rule_lines("passport-jwt.js", source);
}

#[test]
fn reports_the_separate_facebook_client_secret_and_redacts_it() {
    let repo = TempDir::new().unwrap();
    let path = "facebook.js";
    let source = "const Facebook = require('passport-facebook').Strategy;\nnew Facebook({ clientSecret: 'fixture-facebook-secret-never-echo' });\nnew Facebook({ clientSecret: process.env.FACEBOOK_SECRET });\n";
    fs::write(repo.path().join(path), source).unwrap();
    let findings = run_framework_checks(repo.path(), &[path.to_owned()]);
    let matching: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("node-passport-facebook-hardcoded-secret")
        })
        .map(|finding| finding.location.range.start_line)
        .collect();
    assert_eq!(matching, [2]);
    assert!(!serde_json::to_string(&findings)
        .unwrap()
        .contains("fixture-facebook-secret-never-echo"));
}

#[test]
fn keeps_external_public_and_signed_only_or_ambiguous_configuration_clean() {
    let source = r#"const JwtStrategy = require('passport-jwt').Strategy;
const runtimeOptions = configuredOptions;
const provider = (request, rawJwt, done) => done(null, configuredKey);

new JwtStrategy({secretOrKey: process.env.PASSPORT_JWT_SECRET});
new JwtStrategy({secretOrKeyProvider: provider});
new JwtStrategy({secretOrKey: configuredPublicKey, algorithms: ['RS256']});
new JwtStrategy({secretOrKey: '-----BEGIN PUBLIC KEY----- fixture-public-key -----END PUBLIC KEY-----', algorithms: ['RS256']});
new JwtStrategy(runtimeOptions);

let options = {secretOrKey: 'fixture-overwritten-secret-never-echo'};
options = {secretOrKey: process.env.PASSPORT_JWT_SECRET};
new JwtStrategy(options);

const passport = require('passport');
const FacebookStrategy = require('passport-facebook').Strategy;
new FacebookStrategy({clientSecret: 'fixture-client-secret-never-echo'});
new JwtStrategy({clientSecret: 'fixture-not-a-jwt-key-never-echo'});

const LookalikeStrategy = require('./lookalike').Strategy;
new LookalikeStrategy({secretOrKey: 'fixture-lookalike-secret-never-echo'});

let ReassignedStrategy = JwtStrategy;
ReassignedStrategy = FakeStrategy;
new ReassignedStrategy({secretOrKey: 'fixture-reassigned-secret-never-echo'});
"#;

    assert_rule_lines("passport-jwt-controls.js", source);
}

fn assert_rule_lines(file: &str, source: &str) {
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

    if file == "passport-jwt.js" {
        let serialized = serde_json::to_string(&findings).unwrap();
        assert!(!serialized.contains("fixture-passport-secret-never-echo"));
        assert!(!serialized.contains("fixture-inline-secret-never-echo"));
        assert!(!serialized.contains("fixture-alias-secret-never-echo"));
        assert!(!serialized.contains("fixture-this-secret-never-echo"));
    }
}
