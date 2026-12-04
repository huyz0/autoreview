use std::path::Path;

use autoreview_langsupport::Language;
use autoreview_schema::{
    artifact_config::ArtifactChecksConfig, AgentFinding, AnalysisCoverageIssue,
};
use globset::GlobSet;
use tree_sitter::Node;

use super::arguments::{argument_at, call_arguments, plain_string, static_value, Argument};
use super::{calls, children, descendants, location, text, unparenthesized, PythonBindings, Rule};
use crate::analyzers::artifact_policy::compile_policy_paths;

const AUTH_SETTING: &str = "artifactChecks.pythonAuthenticatedEncryptionPaths";
const TLS_SETTING: &str = "artifactChecks.pythonTlsCipherSuites";

pub(super) const AUTHENTICATION: Rule = Rule {
    id: "python-standalone-ciphertext-requires-authentication",
    category: "security",
    subcategories: &["crypto.authenticated-encryption"],
    title: "Python returns ciphertext without built-in authentication",
    message: "Use an authenticated cipher on this policy-scoped ciphertext return.",
    reference: "https://cryptography.io/en/stable/hazmat/primitives/aead/",
};

pub(super) const TLS_CIPHERS: Rule = Rule {
    id: "python-tls-cipher-suite-outside-policy",
    subcategories: &["network.tls"],
    title: "Python TLS context selects a cipher suite outside policy",
    message: "Select only approved cipher suites for this TLS context.",
    reference: "https://docs.python.org/3/library/ssl.html#ssl.SSLContext.set_ciphers",
    ..AUTHENTICATION
};

pub(in crate::analyzers::framework_checks) fn policy_setting(id: &str) -> Option<&'static str> {
    match id {
        id if id == AUTHENTICATION.id => Some(AUTH_SETTING),
        id if id == TLS_CIPHERS.id => Some(TLS_SETTING),
        _ => None,
    }
}

pub(in crate::analyzers::framework_checks) fn run(
    root: &Path,
    paths: &[String],
    config: &ArtifactChecksConfig,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    if config.python_authenticated_encryption_paths.is_empty()
        && config.python_tls_cipher_suites.is_empty()
    {
        return Vec::new();
    }
    let auth = scope(
        &config.python_authenticated_encryption_paths,
        &AUTHENTICATION,
        AUTH_SETTING,
        coverage,
    );
    let tls: Vec<_> = config
        .python_tls_cipher_suites
        .iter()
        .filter_map(|policy| {
            scope(&policy.paths, &TLS_CIPHERS, TLS_SETTING, coverage)
                .map(|matcher| (matcher, &policy.allowed_suites))
        })
        .collect();
    let selected: Vec<_> = paths
        .iter()
        .filter(|path| {
            auth.as_ref().is_some_and(|paths| paths.is_match(path))
                || tls.iter().any(|(paths, _)| paths.is_match(path))
        })
        .cloned()
        .collect();
    super::super::run_sources(
        root,
        &selected,
        |language| language == Language::Python,
        |path, source, syntax, _| {
            let file = PythonBindings::new(syntax, source, root, path);
            let mut findings = Vec::new();
            if auth.as_ref().is_some_and(|paths| paths.is_match(path)) {
                findings.extend(ciphertext_returns(&file, syntax));
            }
            let allowed: Vec<_> = tls
                .iter()
                .filter_map(|(paths, suites)| paths.is_match(path).then_some(suites.as_slice()))
                .collect();
            if !allowed.is_empty() {
                findings.extend(tls_declarations(&file, syntax, &allowed));
            }
            findings
        },
    )
}

fn scope(
    paths: &[String],
    rule: &Rule,
    setting: &str,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Option<GlobSet> {
    match compile_policy_paths(paths) {
        Ok(paths) => Some(paths),
        Err(error) => {
            coverage.push(AnalysisCoverageIssue {
                analyzer: "autoreview-frameworks".into(),
                scope: "rule".into(),
                rule: Some(rule.id.into()),
                reason: "invalid_policy_glob".into(),
                path: Some(".autoreview/config.yaml".into()),
                line: None,
                detail: format!("Could not apply {setting}: {error}"),
            });
            None
        }
    }
}

fn ciphertext_returns<'tree>(
    file: &PythonBindings<'_, 'tree>,
    root: Node<'tree>,
) -> Vec<AgentFinding> {
    descendants(root)
        .filter(|node| node.kind() == "return_statement" && !node.has_error())
        .filter_map(|site| {
            let value = resolved(file, children(site).find(|child| !child.is_extra())?);
            let mode = classic_ciphertext(file, value)?;
            // Explicit authentication in the same function needs its own flow proof.
            let function = std::iter::successors(site.parent(), Node::parent)
                .find(|node| node.kind() == "function_definition")?;
            if descendants(function).any(|node| {
                factory(file, node).is_some_and(|name| {
                    matches!(
                        name.as_str(),
                        "hmac.new"
                            | "hmac.digest"
                            | "cryptography.hazmat.primitives.hmac.HMAC"
                            | "Crypto.Hash.HMAC.new"
                            | "Cryptodome.Hash.HMAC.new"
                    )
                })
            }) {
                return None;
            }
            let mut anchor = location(file.path, site, file.source);
            anchor.snippet = "Return of standalone ciphertext".into();
            let mut evidence = location(file.path, mode, file.source);
            evidence.snippet = "Cipher mode selected here".into();
            Some(AUTHENTICATION.finding(anchor, vec![evidence]))
        })
        .collect()
}

fn classic_ciphertext<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
) -> Option<Node<'tree>> {
    if value.kind() == "call" {
        let (receiver, "encrypt") = method(file, value)? else {
            return None;
        };
        let setup = resolved(file, receiver);
        let name = factory(file, setup)?;
        if !matches!(
            name.as_str(),
            "Crypto.Cipher.AES.new" | "Cryptodome.Cipher.AES.new"
        ) {
            return None;
        }
        let mode = mode_argument(file, setup)?;
        let target = file.bindings.resolve_aliases(mode)?;
        let cipher = name.strip_suffix(".new")?;
        let constant = target.name.strip_prefix(cipher)?.strip_prefix('.')?;
        return (target.import.is_some()
            && !calls::local_module(file.project, file.path, &target.name)
            && matches!(
                constant,
                "MODE_CBC" | "MODE_CFB" | "MODE_CTR" | "MODE_ECB" | "MODE_OFB"
            ))
        .then_some(mode);
    }

    if value.kind() != "binary_operator"
        || text(value.child_by_field_name("operator")?, file.source) != "+"
    {
        return None;
    }
    let (left, "update") = method(file, resolved(file, value.child_by_field_name("left")?))? else {
        return None;
    };
    let (right, "finalize") = method(file, resolved(file, value.child_by_field_name("right")?))?
    else {
        return None;
    };
    let encryptor = resolved(file, left);
    if encryptor != resolved(file, right) {
        return None;
    }
    let (cipher, "encryptor") = method(file, encryptor)? else {
        return None;
    };
    let setup = resolved(file, cipher);
    if !matches!(
        factory(file, setup)?.as_str(),
        "cryptography.hazmat.primitives.ciphers.Cipher"
            | "cryptography.hazmat.primitives.ciphers.base.Cipher"
    ) {
        return None;
    }
    let mode = mode_argument(file, setup)?;
    let name = factory(file, mode)?;
    matches!(
        name.strip_prefix("cryptography.hazmat.primitives.ciphers.modes."),
        Some("CBC" | "CFB" | "CFB8" | "CTR" | "ECB" | "OFB")
    )
    .then_some(mode)
}

fn mode_argument<'tree>(
    file: &PythonBindings<'_, 'tree>,
    setup: Node<'tree>,
) -> Option<Node<'tree>> {
    match argument_at(setup, 1, "mode", file.source)? {
        Argument::Value(value) => Some(resolved(file, value)),
        Argument::Omitted => None,
    }
}

fn resolved<'tree>(file: &PythonBindings<'_, 'tree>, node: Node<'tree>) -> Node<'tree> {
    static_value(&file.bindings, unparenthesized(node)).0
}

fn method<'tree, 'source>(
    file: &PythonBindings<'source, 'tree>,
    node: Node<'tree>,
) -> Option<(Node<'tree>, &'source str)> {
    let callee = unparenthesized(node.child_by_field_name("function")?);
    Some((
        callee.child_by_field_name("object")?,
        text(callee.child_by_field_name("attribute")?, file.source),
    ))
}

fn factory<'tree>(file: &PythonBindings<'_, 'tree>, node: Node<'tree>) -> Option<String> {
    if node.kind() != "call" {
        return None;
    }
    let target = file
        .bindings
        .resolve_aliases(node.child_by_field_name("function")?)?;
    (target.import.is_some() && !calls::local_module(file.project, file.path, &target.name))
        .then_some(target.name)
}

fn tls_declarations<'tree>(
    file: &PythonBindings<'_, 'tree>,
    root: Node<'tree>,
    allowed: &[&[String]],
) -> Vec<AgentFinding> {
    let calls: Vec<_> = descendants(root)
        .filter_map(|node| {
            let (receiver, "set_ciphers") = method(file, node)? else {
                return None;
            };
            let context = resolved(file, receiver);
            let name = factory(file, context)?;
            matches!(
                name.as_str(),
                "ssl.SSLContext" | "ssl.create_default_context"
            )
            .then_some((node, context))
        })
        .collect();
    calls
        .iter()
        .filter_map(|&(site, context)| {
            // Multiple writes to the same context need effective ordering and branch evidence.
            if calls
                .iter()
                .any(|&(other, target)| site != other && context == target)
            {
                return None;
            }
            let (args, keywords) = call_arguments(file.source, site)?;
            let [configured] = args.as_slice() else {
                return None;
            };
            if !keywords.is_empty() {
                return None;
            }
            let value = resolved(file, *configured);
            let expression = plain_string(value, file.source)?;
            let suites: Vec<_> = expression.split(':').collect();
            if !suites.iter().all(|name| explicit_suite_name(name))
                || suites.iter().all(|name| {
                    allowed
                        .iter()
                        .all(|listed| listed.iter().any(|suite| suite == name))
                })
            {
                return None;
            }
            let mut anchor = location(file.path, site, file.source);
            anchor.snippet = "TLS cipher-suite selection".into();
            let mut evidence = location(file.path, value, file.source);
            evidence.snippet = "Cipher-suite expression declared here".into();
            Some(TLS_CIPHERS.finding(anchor, vec![evidence]))
        })
        .collect()
}

fn explicit_suite_name(name: &str) -> bool {
    let Some((prefix, hash)) = name.rsplit_once('-') else {
        return false;
    };
    !prefix.is_empty()
        && prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && matches!(hash, "MD5" | "SHA" | "SHA256" | "SHA384" | "SHA512")
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_schema::artifact_config::PythonTlsCipherScope;

    #[test]
    fn scoped_python_crypto_policies_require_bound_modes_and_explicit_tls_suites() {
        let root = tempfile::tempdir().unwrap();
        let source = r#"import ssl
import hmac
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def encrypt(key, iv, value):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(value)  # finding: auth

def encrypt_with_tag(key, nonce, value):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.encrypt_and_digest(value)

def return_pair(key, iv, value, authenticator):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    encrypted = cipher.encrypt(value)
    return encrypted, authenticator(encrypted)

def return_while_authenticating(key, iv, value, mac_key):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    encrypted = cipher.encrypt(value)
    tag = hmac.digest(mac_key, encrypted, 'sha256')
    return encrypted

def encrypt_context(key, iv, value):
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    encrypted = encryptor.update(value) + encryptor.finalize()
    return encrypted  # finding: auth

def unrelated_context(key, iv, value):
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    sender = cipher.encryptor()
    other = cipher.encryptor()
    return sender.update(value) + other.finalize()

ctx = ssl.create_default_context()
suites = 'ECDHE-ECDSA-AES128-GCM-SHA256:DHE-RSA-AES128-SHA'
ctx.set_ciphers(suites)  # finding: tls

approved = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
approved.set_ciphers('ECDHE-ECDSA-AES128-GCM-SHA256')

symbolic = ssl.create_default_context()
symbolic.set_ciphers('HIGH:!aNULL')

overridden = ssl.create_default_context()
overridden.set_ciphers('DHE-RSA-AES128-SHA')
overridden.set_ciphers('ECDHE-ECDSA-AES128-GCM-SHA256')
"#;
        std::fs::write(root.path().join("covered.py"), source).unwrap();
        std::fs::write(root.path().join("excluded.py"), source).unwrap();
        let paths = vec!["covered.py".into(), "excluded.py".into()];
        let mut coverage = Vec::new();
        assert!(run(
            root.path(),
            &paths,
            &ArtifactChecksConfig::default(),
            &mut coverage
        )
        .is_empty());
        let config = ArtifactChecksConfig {
            python_authenticated_encryption_paths: vec!["covered.py".into()],
            python_tls_cipher_suites: vec![PythonTlsCipherScope {
                paths: vec!["covered.py".into()],
                allowed_suites: vec!["ECDHE-ECDSA-AES128-GCM-SHA256".into()],
            }],
            ..ArtifactChecksConfig::default()
        };
        let findings = run(root.path(), &paths, &config, &mut coverage);
        let mut actual: Vec<_> = findings
            .iter()
            .map(|item| {
                (
                    item.location.range.start_line as usize,
                    item.source.rule_id.as_deref().unwrap(),
                    item.location.path.as_str(),
                )
            })
            .collect();
        actual.sort_unstable();
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter_map(|(index, line)| {
                let rule = if line.ends_with("# finding: auth") {
                    AUTHENTICATION.id
                } else if line.ends_with("# finding: tls") {
                    TLS_CIPHERS.id
                } else {
                    return None;
                };
                Some((index + 1, rule, "covered.py"))
            })
            .collect();
        assert!(coverage.is_empty());
        assert_eq!(actual, expected);
    }
}
