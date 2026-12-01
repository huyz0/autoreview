use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{children, descendants, jdk, Hierarchy, Java};
use crate::analyzers::framework_checks::Rule;

const CIPHER: &str = "javax.crypto.Cipher";
const SSL_CONTEXT: &str = "javax.net.ssl.SSLContext";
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
        .collect()
}

fn inspect<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    if java.field(call, "name") != Some("getInstance") {
        return None;
    }
    let receiver = call.child_by_field_name("object")?;
    let mut arguments = children(call.child_by_field_name("arguments")?)
        .filter(|argument| !matches!(argument.kind(), "line_comment" | "block_comment"));
    let value = jdk::literal(java, arguments.next()?)?;
    if arguments.count() > 1 {
        return None;
    }
    let (owner, snippet, rule) = match java.text(receiver) {
        "Cipher" | CIPHER => (CIPHER, "Cipher.getInstance(…)", cipher_rule(value)?),
        "SSLContext" | SSL_CONTEXT => (
            SSL_CONTEXT,
            "SSLContext.getInstance(…)",
            protocol_rule(value)?,
        ),
        _ => return None,
    };
    if !jdk::standard_receiver(java, types, receiver, owner) {
        return None;
    }
    let mut anchor = java.location(call);
    anchor.snippet = snippet.into();
    let mut finding = rule.finding(anchor, Vec::new());
    if let Some(metadata) = &mut finding.meta {
        metadata.insert("cwe".into(), serde_json::json!(["CWE-327"]));
    }
    Some(finding)
}

fn cipher_rule(value: &str) -> Option<&'static Rule> {
    let upper = value.to_ascii_uppercase();
    let mut segments = upper.split('/').map(str::trim);
    let algorithm = segments.next()?;
    let mode = segments.next();
    let padding = segments.next();
    if segments.next().is_some()
        || mode.is_some() != padding.is_some()
        || mode == Some("")
        || padding == Some("")
    {
        return None;
    }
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
