use autoreview_schema::AgentFinding;

use super::{
    children, descendants,
    jdk::{literal, standard_receiver},
    Hierarchy, Java,
};
use crate::analyzers::framework_checks::Rule;

const SYSTEM: &str = "java.lang.System";
const JSSE: &str =
    "https://docs.oracle.com/en/java/javase/25/security/java-secure-socket-extension-jsse-reference-guide.html";

pub(in crate::analyzers::framework_checks) const LEGACY_PROTOCOLS_RULE: Rule = Rule {
    id: "java-jsse-client-obsolete-tls-protocol",
    category: "security",
    subcategories: &["transport.tls"],
    title: "JSSE client protocol list requests obsolete TLS or SSL",
    message: "Remove SSLv3, TLSv1, and TLSv1.1 from the JSSE client protocol list. Prefer the provider defaults or a list containing only supported modern protocols.",
    reference: JSSE,
};

pub(in crate::analyzers::framework_checks) const UNSAFE_RENEGOTIATION_RULE: Rule = Rule {
    id: "java-jsse-unsafe-renegotiation-enabled",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Unsafe JSSE renegotiation is requested",
    message: "Remove this property or set it to false. Update the peers that require legacy renegotiation.",
    reference: JSSE,
};

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|node| node.kind() == "method_invocation" && !node.has_error())
        .filter_map(|call| {
            if java.field(call, "name") != Some("setProperty") {
                return None;
            }
            let mut arguments = children(call.child_by_field_name("arguments")?)
                .filter(|argument| !matches!(argument.kind(), "line_comment" | "block_comment"));
            let property = literal(java, arguments.next()?)?;
            let value = literal(java, arguments.next()?)?;
            if arguments.next().is_some() {
                return None;
            }
            let rule = match property {
                "jdk.tls.client.protocols"
                    if value
                        .split(',')
                        .map(str::trim)
                        .any(|entry| matches!(entry, "SSLv3" | "TLSv1" | "TLSv1.1")) =>
                {
                    &LEGACY_PROTOCOLS_RULE
                }
                "sun.security.ssl.allowUnsafeRenegotiation"
                    if value.eq_ignore_ascii_case("true") =>
                {
                    &UNSAFE_RENEGOTIATION_RULE
                }
                _ => return None,
            };
            let receiver = call.child_by_field_name("object")?;
            if !standard_receiver(java, types, receiver, SYSTEM) {
                return None;
            }
            let mut anchor = java.location(call);
            anchor.snippet = format!("System.setProperty(\"{property}\", …)");
            Some(rule.finding(anchor, Vec::new()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsse_checks_require_literal_configuration_on_the_standard_system_class() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"package example;
class Transport {
    void configure(String key) {
        java.lang.System.setProperty("jdk.tls.client.protocols", "TLSv1.3, SSLv3");
        System.setProperty("jdk.tls.client.protocols", "TLSv1.1");
        System.setProperty("sun.security.ssl.allowUnsafeRenegotiation", "TRUE");
        System.setProperty("jdk.tls.client.protocols", "TLS1,TLSv1.2");
        System.setProperty("jdk.tls.client.protocols", "TLSv1.3,TLSv1.2");
        System.setProperty("sun.security.ssl.allowUnsafeRenegotiation", "false");
        System.setProperty("sun.security.ssl.allowUnsafeRenegotiation", true);
        System.setProperty(key, "TLSv1");
    }
}
"#;
        std::fs::write(directory.path().join("Transport.java"), source).unwrap();
        std::fs::write(
            directory.path().join("Local.java"),
            r#"package local;
class System { static void setProperty(String key, String value) {} }
class Local { void configure() { System.setProperty("jdk.tls.client.protocols", "TLSv1"); } }
"#,
        )
        .unwrap();
        let findings = crate::analyzers::framework_checks::java::run(
            directory.path(),
            &["Transport.java".into(), "Local.java".into()],
        );
        let hits: Vec<_> = findings
            .iter()
            .filter_map(|finding| {
                let id = finding.source.rule_id.as_deref()?;
                matches!(
                    id,
                    "java-jsse-client-obsolete-tls-protocol"
                        | "java-jsse-unsafe-renegotiation-enabled"
                )
                .then_some((
                    id,
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                ))
            })
            .collect();
        assert_eq!(
            hits,
            [
                (LEGACY_PROTOCOLS_RULE.id, "Transport.java", 4),
                (LEGACY_PROTOCOLS_RULE.id, "Transport.java", 5),
                (UNSAFE_RENEGOTIATION_RULE.id, "Transport.java", 6),
            ]
        );
    }
}
