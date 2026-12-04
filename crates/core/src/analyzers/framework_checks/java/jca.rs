use autoreview_schema::{AgentFinding, Location};
use tree_sitter::Node;

use super::{children, descendants, jdk, Hierarchy, Java};
use crate::analyzers::framework_checks::Rule;

mod kotlin;
mod parameters;
mod transformation;
pub(in crate::analyzers::framework_checks) use kotlin::inspect as inspect_kotlin;
pub(in crate::analyzers::framework_checks) use kotlin::{
    KOTLIN_APACHE_DEPRECATED, KOTLIN_COMMONS_DIGEST, KOTLIN_DIGEST_HEX, KOTLIN_NULL_CIPHER,
    KOTLIN_RSA_KEY_SIZE,
};
pub(super) use parameters::findings as fixed_parameter_findings;
pub(in crate::analyzers::framework_checks) use parameters::RULES as FIXED_PARAMETER_RULES;

const CIPHER: &str = "javax.crypto.Cipher";
const KEY_GENERATOR: &str = "javax.crypto.KeyGenerator";
const SSL_CONTEXT: &str = "javax.net.ssl.SSLContext";
const MAX_CONSTANT_NODES: u8 = 32;
const CIPHER_REFERENCE: &str =
    "https://docs.oracle.com/en/java/javase/25/docs/api/java.base/javax/crypto/Cipher.html";

pub(in crate::analyzers::framework_checks) const CIPHER_ECB_RULE: Rule = Rule {
    id: "java-cipher-ecb-mode",
    category: "security",
    subcategories: &["crypto.mode"],
    title: "JCA symmetric cipher explicitly requests ECB mode",
    message: "Use an authenticated mode suitable for the data format. ECB reveals repeated plaintext blocks.",
    reference: CIPHER_REFERENCE,
};
pub(in crate::analyzers::framework_checks) const CIPHER_DEFAULT_AES_RULE: Rule = Rule {
    id: "java-cipher-default-aes-mode",
    title: "JCA AES transformation leaves the mode and padding to its provider",
    message: "Specify the required transformation explicitly. Some providers use ECB when AES is requested without a mode.",
    ..CIPHER_ECB_RULE
};
pub(in crate::analyzers::framework_checks) const CIPHER_WEAK_RULE: Rule = Rule {
    id: "java-cipher-weak-algorithm",
    subcategories: &["crypto.algorithm"],
    title: "JCA cipher requests a legacy encryption algorithm",
    message: "Replace the legacy encryption algorithm with a supported authenticated cipher and plan for migration of existing ciphertext.",
    ..CIPHER_ECB_RULE
};
pub(in crate::analyzers::framework_checks) const DES_RULE: Rule = Rule {
    id: "java-cipher-des",
    title: "JCA requests single DES",
    message: "Use a supported authenticated cipher for new encryption and plan migration of existing DES ciphertext.",
    reference: "https://www.nist.gov/news-events/news/2005/06/nist-withdraws-outdated-data-encryption-standard",
    ..CIPHER_WEAK_RULE
};
pub(in crate::analyzers::framework_checks) const DESEDE_RULE: Rule = Rule {
    id: "java-cipher-desede",
    title: "JCA requests Triple DES",
    message: "Use a supported authenticated cipher for new encryption and plan migration of existing Triple DES ciphertext.",
    reference: "https://csrc.nist.gov/News/2023/nist-to-withdraw-sp-800-67-rev-2",
    ..CIPHER_WEAK_RULE
};
pub(in crate::analyzers::framework_checks) const RSA_NO_PADDING_RULE: Rule = Rule {
    id: "java-cipher-rsa-no-padding",
    title: "JCA requests RSA encryption without padding",
    message: "Use an RSA-OAEP transformation and compatible OAEP parameters for both ends of the protocol.",
    ..CIPHER_ECB_RULE
};
pub(in crate::analyzers::framework_checks) const SSL_CONTEXT_OBSOLETE_RULE: Rule = Rule {
    id: "java-ssl-context-obsolete-protocol",
    subcategories: &["transport.tls"],
    title: "JSSE context explicitly requests an obsolete protocol",
    message: "Use the provider's negotiated TLS context with obsolete versions disabled, or configure the required modern version.",
    reference: "https://docs.oracle.com/en/java/javase/25/security/oracle-providers.html",
    ..CIPHER_ECB_RULE
};

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|call| call.kind() == "method_invocation" && !call.has_error())
        .filter_map(|call| inspect(java, types, call))
        .flat_map(|(anchor, rules)| {
            rules
                .into_iter()
                .flatten()
                .map(move |rule| finding(rule, anchor.clone()))
        })
        .collect()
}

fn inspect<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
) -> Option<(Location, [Option<&'static Rule>; 2])> {
    if java.field(call, "name") != Some("getInstance") {
        return None;
    }
    let receiver = call.child_by_field_name("object")?;
    let mut arguments = children(call.child_by_field_name("arguments")?)
        .filter(|argument| !matches!(argument.kind(), "line_comment" | "block_comment"));
    let value = arguments.next()?;
    if arguments.count() > 1 {
        return None;
    }
    let (owner, snippet, rules) = match java.text(receiver) {
        "Cipher" | CIPHER => {
            let rules = if let Some(literal) = jdk::literal(java, value) {
                cipher_rules(literal)
            } else {
                let [mode, _] = cipher_rules(&transformation::value(java, types, value)?);
                [
                    mode.filter(|rule| {
                        matches!(
                            rule.id,
                            "java-cipher-ecb-mode" | "java-cipher-default-aes-mode"
                        )
                    }),
                    None,
                ]
            };
            (CIPHER, "Cipher.getInstance(…)", rules)
        }
        "KeyGenerator" | KEY_GENERATOR => (
            KEY_GENERATOR,
            "KeyGenerator.getInstance(…)",
            [key_rule(jdk::literal(java, value)?), None],
        ),
        "SSLContext" | SSL_CONTEXT => (
            SSL_CONTEXT,
            "SSLContext.getInstance(…)",
            [protocol_rule(jdk::literal(java, value)?), None],
        ),
        _ => return None,
    };
    if rules.iter().all(Option::is_none) || !jdk::standard_receiver(java, types, receiver, owner) {
        return None;
    }
    let mut anchor = java.location(call);
    anchor.snippet = snippet.into();
    Some((anchor, rules))
}

fn finding(rule: &Rule, anchor: Location) -> AgentFinding {
    let mut finding = rule.finding(anchor, Vec::new());
    if let Some(metadata) = &mut finding.meta {
        let cwe = match rule.id {
            "java-cipher-des" | "java-cipher-desede" | "java-cipher-rsa-no-padding" => "CWE-326",
            _ => "CWE-327",
        };
        metadata.insert("cwe".into(), serde_json::json!([cwe]));
    }
    finding
}

fn cipher_rules(value: &str) -> [Option<&'static Rule>; 2] {
    let upper = value.to_ascii_uppercase();
    let mut segments = upper.split('/').map(str::trim);
    let algorithm = segments.next().unwrap_or_default();
    let mode = segments.next();
    let padding = segments.next();
    if segments.next().is_some()
        || mode.is_some() != padding.is_some()
        || mode == Some("")
        || padding == Some("")
    {
        return [None, None];
    }
    let algorithm_rule = if algorithm == "RSA"
        && matches!(mode, Some("NONE" | "ECB"))
        && padding == Some("NOPADDING")
    {
        Some(&RSA_NO_PADDING_RULE)
    } else {
        key_rule(algorithm)
    };
    let general_rule = general_cipher_rule(algorithm, mode);
    [general_rule, algorithm_rule]
}

fn key_rule(algorithm: &str) -> Option<&'static Rule> {
    if algorithm.eq_ignore_ascii_case("DES") {
        Some(&DES_RULE)
    } else if algorithm.eq_ignore_ascii_case("DESede") {
        Some(&DESEDE_RULE)
    } else {
        None
    }
}

fn general_cipher_rule(algorithm: &str, mode: Option<&str>) -> Option<&'static Rule> {
    if matches!(algorithm, "BLOWFISH" | "RC2" | "RC4" | "ARCFOUR") {
        return Some(&CIPHER_WEAK_RULE);
    }
    if algorithm == "AES" && mode.is_none() {
        return Some(&CIPHER_DEFAULT_AES_RULE);
    }
    if mode == Some("ECB")
        && matches!(
            algorithm,
            "AES" | "AES_128" | "AES_192" | "AES_256" | "DES" | "DESEDE" | "CAMELLIA" | "SM4"
        )
    {
        return Some(&CIPHER_ECB_RULE);
    }
    None
}

fn protocol_rule(value: &str) -> Option<&'static Rule> {
    jdk::obsolete_tls_protocol(value).then_some(&SSL_CONTEXT_OBSOLETE_RULE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_exact_legacy_algorithms_and_rsa_padding_in_java_and_kotlin() {
        let directory = tempfile::tempdir().unwrap();
        let java = r#"import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
class Security {
    Object single = Cipher.getInstance("dEs");
    Object triple = Cipher.getInstance("DESede/CBC/PKCS5Padding");
    Object keys = KeyGenerator.getInstance("DES");
    Object threeKeys = KeyGenerator.getInstance("DESede", "SunJCE");
    Object raw1 = Cipher.getInstance("RSA/None/NoPadding");
    Object raw2 = Cipher.getInstance("RSA/ECB/NoPadding");
    Object padded = Cipher.getInstance("RSA/ECB/OAEPPadding");
    Object authenticated = Cipher.getInstance("AES/GCM/NoPadding");
    Object lookalike = Fake.getInstance("DES");
    Object invalid = Cipher.getInstance("DES/CBC");
    Object missing = Cipher.getInstance("RSA");
}
"#;
        let kotlin = r#"import javax.crypto.Cipher as Crypto
import javax.crypto.KeyGenerator
import example.Cipher
fun security(runtimeMode: String) {
    Crypto.getInstance("DES")
    javax.crypto.Cipher.getInstance("DESede")
    KeyGenerator.getInstance("DESede", "SunJCE")
    Crypto.getInstance("RSA/NONE/NoPadding")
    Crypto.getInstance("AES/GCM/NoPadding")
    Crypto.getInstance("RSA/ECB/OAEPPadding")
    Crypto.getInstance("DES/${runtimeMode}/PKCS5Padding")
    Cipher.getInstance("DES")
    Crypto.getInstance("AES/ECB/NoPadding")
    javax.crypto.Cipher.getInstance("DES/ECB/PKCS5Padding")
    Cipher.getInstance("AES/ECB/NoPadding")
}
"#;
        let shadow = r#"import javax.crypto.Cipher as Crypto
fun shadow(Crypto: FakeCipher) {
    Crypto.getInstance("DES")
}
"#;
        let wildcard = r#"import javax.crypto.*
fun kotlinProviders() {
    Cipher.getInstance("DESede")
    KeyGenerator.getInstance("DES")
}
"#;
        let ambiguous = r#"import javax.crypto.*
import legacy.crypto.*
fun kotlinProviders() {
    Cipher.getInstance("DESede")
}
"#;
        for (path, source) in [
            ("Security.java", java),
            ("Security.kt", kotlin),
            ("Scope.kt", shadow),
            ("Wildcard.kt", wildcard),
            ("Ambiguous.kt", ambiguous),
        ] {
            std::fs::write(directory.path().join(path), source).unwrap();
        }
        let mut parser =
            autoreview_langsupport::parser_for(autoreview_langsupport::Language::Kotlin).unwrap();
        let syntax = parser.parse(kotlin, None).unwrap();
        assert!(
            !syntax.root_node().has_error(),
            "{}",
            syntax.root_node().to_sexp()
        );
        let findings = super::super::super::run_framework_checks(
            directory.path(),
            &[
                "Security.java".into(),
                "Security.kt".into(),
                "Scope.kt".into(),
                "Wildcard.kt".into(),
                "Ambiguous.kt".into(),
            ],
        );
        let hits = findings
            .iter()
            .filter_map(|finding| {
                let id = finding.source.rule_id.as_deref()?;
                [
                    DES_RULE.id,
                    DESEDE_RULE.id,
                    RSA_NO_PADDING_RULE.id,
                    CIPHER_ECB_RULE.id,
                ]
                .contains(&id)
                .then_some((
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                    id,
                ))
            })
            .collect::<Vec<_>>();
        assert_eq!(
            hits,
            [
                ("Security.java", 4, DES_RULE.id),
                ("Security.java", 5, DESEDE_RULE.id),
                ("Security.java", 6, DES_RULE.id),
                ("Security.java", 7, DESEDE_RULE.id),
                ("Security.java", 8, RSA_NO_PADDING_RULE.id),
                ("Security.java", 9, RSA_NO_PADDING_RULE.id),
                ("Security.kt", 5, DES_RULE.id),
                ("Security.kt", 6, DESEDE_RULE.id),
                ("Security.kt", 7, DESEDE_RULE.id),
                ("Security.kt", 8, RSA_NO_PADDING_RULE.id),
                ("Security.kt", 13, CIPHER_ECB_RULE.id),
                ("Security.kt", 14, CIPHER_ECB_RULE.id),
                ("Security.kt", 14, DES_RULE.id),
                ("Wildcard.kt", 3, DESEDE_RULE.id),
                ("Wildcard.kt", 4, DES_RULE.id),
            ]
        );
    }

    #[test]
    fn jca_uses_the_standard_receiver_through_shadowing_and_provider_choices() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"import javax.crypto.Cipher;
import javax.net.ssl.SSLContext;
class Config {
    {
        Fake Cipher = new Fake();
        Cipher.getInstance("AES");
    }
    void choices(Object input) throws Exception {
        if (input instanceof Fake Cipher) {
            Cipher.getInstance("RC4");
        }
        try (Fake SSLContext = new Fake()) {
            SSLContext.getInstance("TLSv1");
        }
        javax.crypto.Cipher.getInstance("AES/ECB/NoPadding");
        javax.crypto.Cipher.getInstance("RSA/ECB/OAEPPadding");
        javax.crypto.Cipher.getInstance("RC2//PKCS5Padding");
        javax.net.ssl.SSLContext.getInstance("TLSv1.1");
        javax.net.ssl.SSLContext.getInstance("SSLv2");
    }
    Object nested = new Object() {
        Fake Cipher = new Fake();
        Object value = Cipher.getInstance("RC4");
    };
}
record RecordConfig(Fake Cipher) {
    Object value() { return Cipher.getInstance("AES"); }
}
class Fake implements AutoCloseable {
    Object getInstance(String name) { return null; }
    public void close() {}
}
"#;
        std::fs::write(directory.path().join("Config.java"), source).unwrap();
        let findings = super::super::run(directory.path(), &["Config.java".into()]);
        let hits: Vec<_> = findings
            .iter()
            .filter_map(|finding| {
                let id = finding.source.rule_id.as_deref()?;
                [
                    CIPHER_ECB_RULE.id,
                    CIPHER_DEFAULT_AES_RULE.id,
                    CIPHER_WEAK_RULE.id,
                    SSL_CONTEXT_OBSOLETE_RULE.id,
                ]
                .contains(&id)
                .then_some((id, finding.location.range.start_line))
            })
            .collect();
        assert_eq!(
            hits,
            [(CIPHER_ECB_RULE.id, 15), (SSL_CONTEXT_OBSOLETE_RULE.id, 18)]
        );
    }
}
