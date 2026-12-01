use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{children, descendants, jdk, Hierarchy, Java};
use crate::analyzers::framework_checks::Rule;

const MESSAGE_DIGEST: &str = "java.security.MessageDigest";
const COMMONS_DIGEST: &str = "org.apache.commons.codec.digest.DigestUtils";
const GUAVA_HASHING: &str = "com.google.common.hash.Hashing";

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-weak-hash",
    category: "security",
    subcategories: &["crypto.algorithm"],
    title: "Java digest requests MD5 or SHA-1",
    message: "MD5 and SHA-1 are unsuitable for collision-resistant hashing. Use a digest or authentication scheme appropriate to the purpose.",
    reference: "https://cwe.mitre.org/data/definitions/327.html",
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
    let method = java.field(call, "name")?;
    let receiver = call.child_by_field_name("object")?;
    let mut arguments =
        children(call.child_by_field_name("arguments")?).filter(|argument| !argument.is_extra());
    let first = arguments.next();
    let (owner, site) = match method {
        "getInstance"
            if arguments.nth(1).is_none() && weak_algorithm(jdk::literal(java, first?)?) =>
        {
            (MESSAGE_DIGEST, call)
        }
        "getMd5Digest" | "getSha1Digest" if first.is_none() => {
            let consumer = call.parent()?;
            if consumer.kind() != "method_invocation"
                || consumer.child_by_field_name("object") != Some(call)
                || java.field(consumer, "name") != Some("digest")
            {
                return None;
            }
            (COMMONS_DIGEST, consumer)
        }
        "md5" | "sha1" if first.is_none() => (GUAVA_HASHING, call),
        "md5" | "md5Hex" | "sha1" | "sha1Hex" if first.is_some() && arguments.next().is_none() => {
            (COMMONS_DIGEST, call)
        }
        _ => return None,
    };
    if !jdk::standard_receiver(java, types, receiver, owner) {
        return None;
    }
    let mut anchor = java.location(site);
    // The old pattern used complete source lines in its finding fingerprint.
    let start = java.source[..site.start_byte()]
        .rfind('\n')
        .map_or(0, |line| line + 1);
    let end = site.end_byte()
        + java.source[site.end_byte()..]
            .find('\n')
            .unwrap_or(java.source.len() - site.end_byte());
    anchor.snippet = java.source[start..end].trim_end_matches('\r').into();
    let related = (site != call).then(|| java.location(call));
    let mut finding = RULE.finding(anchor, related.into_iter().collect());
    finding.confidence = 1.0;
    if let Some(metadata) = &mut finding.meta {
        metadata.insert("cwe".into(), serde_json::json!(["CWE-327"]));
        metadata.insert("owasp".into(), serde_json::json!(["A02:2021"]));
    }
    Some(finding)
}

fn weak_algorithm(name: &str) -> bool {
    ["MD5", "SHA1", "SHA-1"]
        .iter()
        .any(|algorithm| name.eq_ignore_ascii_case(algorithm))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_hash_keeps_the_existing_builtin_fixture_contract() {
        let directory = tempfile::tempdir().unwrap();
        let files = [
            (
                "Positive.java",
                include_str!("../../../../tests/fixtures/rules/java-weak-hash/positive.java"),
            ),
            (
                "Negative.java",
                include_str!("../../../../tests/fixtures/rules/java-weak-hash/negative.java"),
            ),
        ];
        for (name, source) in files {
            std::fs::write(directory.path().join(name), source).unwrap();
        }
        let findings = super::super::run(
            directory.path(),
            &["Positive.java".into(), "Negative.java".into()],
        );
        let paths: Vec<_> = findings
            .iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .map(|finding| finding.location.path.as_str())
            .collect();
        assert_eq!(paths, ["Positive.java"]);
    }
}
