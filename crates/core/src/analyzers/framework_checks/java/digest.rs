use std::path::Path;

use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{children, descendants, jdk, Hierarchy, Java};
use crate::analyzers::framework_checks::{digest_policy, parse_source, Rule};

const MESSAGE_DIGEST: &str = "java.security.MessageDigest";
const COMMONS_DIGEST: &str = "org.apache.commons.codec.digest.DigestUtils";
const COMMONS_ALGORITHMS: &str = "org.apache.commons.codec.digest.MessageDigestAlgorithms";
const GUAVA_HASHING: &str = "com.google.common.hash.Hashing";

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-weak-hash",
    category: "security",
    subcategories: &["crypto.algorithm"],
    title: "Java digest requests MD5 or SHA-1",
    message: "MD5 and SHA-1 are unsuitable for collision-resistant hashing. Use a digest or authentication scheme appropriate to the purpose.",
    reference: "https://cwe.mitre.org/data/definitions/327.html",
};

pub(in crate::analyzers::framework_checks) const PASSWORD_MD5: Rule = Rule {
    id: "java-spring-password-uses-md5",
    subcategories: &["crypto.password-hashing"],
    title: "Spring Security receives a password encoded with MD5",
    message: "Use an approved password hashing scheme through the application's PasswordEncoder.",
    reference: "https://docs.spring.io/spring-security/reference/features/authentication/password-storage.html",
    ..RULE
};

pub(in crate::analyzers::framework_checks) fn digest_224_findings(
    project: &Path,
    paths: &[String],
) -> Vec<AgentFinding> {
    let mut paths = paths
        .iter()
        .filter(|path| path.ends_with(".java"))
        .peekable();
    if paths.peek().is_none() {
        return Vec::new();
    }
    let Some(mut parser) = parser_for(Language::Java) else {
        return Vec::new();
    };
    let hierarchy = Hierarchy::load(project);
    let mut findings = Vec::new();
    for path in paths {
        let Some((source, tree)) = parse_source(&mut parser, &project.join(path)) else {
            continue;
        };
        let java = Java::new(path, &source, &tree);
        findings.extend(
            descendants(java.root)
                .filter(|node| digest_224(&java, &hierarchy, *node))
                .map(|node| digest_policy::finding(path, &source, node)),
        );
    }
    findings
}

fn digest_224<'tree>(java: &Java<'tree>, types: &Hierarchy, node: Node<'tree>) -> bool {
    if !matches!(
        node.kind(),
        "method_invocation" | "object_creation_expression"
    ) || node.has_error()
    {
        return false;
    }
    let Some(arguments) = node.child_by_field_name("arguments") else {
        return false;
    };
    let mut arguments = children(arguments).filter(|argument| !argument.is_extra());
    let first = arguments.next();
    let arity = arguments.count() + usize::from(first.is_some());
    if node.kind() == "object_creation_expression" {
        return arity == 1
            && node
                .child_by_field_name("type")
                .is_some_and(|kind| jdk::type_name_is(java, types, kind, COMMONS_DIGEST))
            && first.is_some_and(|value| commons_224(java, types, value));
    }
    let Some(receiver) = node.child_by_field_name("object") else {
        return false;
    };
    match (java.field(node, "name"), arity) {
        (Some("getInstance"), 1 | 2) => {
            first
                .and_then(|value| jdk::literal(java, value))
                .is_some_and(digest_policy::is_224_algorithm)
                && jdk::standard_receiver(java, types, receiver, MESSAGE_DIGEST)
        }
        (Some("getSha3_224Digest" | "getSha512_224Digest"), 0)
        | (Some("sha3_224" | "sha3_224Hex" | "sha512_224" | "sha512_224Hex"), 1) => {
            jdk::standard_receiver(java, types, receiver, COMMONS_DIGEST)
        }
        _ => false,
    }
}

fn commons_224<'tree>(java: &Java<'tree>, types: &Hierarchy, value: Node<'tree>) -> bool {
    const CONSTANTS: &[&str] = &["SHA_224", "SHA_512_224", "SHA3_224"];
    if let Some(literal) = jdk::literal(java, value) {
        return digest_policy::is_224_algorithm(literal);
    }
    if value.kind() == "field_access" {
        return java
            .field(value, "field")
            .is_some_and(|field| CONSTANTS.contains(&field))
            && value.child_by_field_name("object").is_some_and(|owner| {
                jdk::standard_receiver(java, types, owner, COMMONS_ALGORITHMS)
            });
    }
    let name = java.text(value);
    value.kind() == "identifier"
        && CONSTANTS.contains(&name)
        && super::bindings::visible_value(java, value, name).is_none()
        && !descendants(java.root)
            .filter(|node| node.kind() == "variable_declarator")
            .any(|node| java.field(node, "name") == Some(name))
        && children(java.root).any(|node| {
            node.kind() == "import_declaration"
                && java
                    .import_name(node)
                    .strip_prefix("static ")
                    .and_then(|import| import.rsplit_once('.'))
                    == Some((COMMONS_ALGORITHMS, name))
        })
}

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|call| !call.has_error())
        .filter_map(|call| match call.kind() {
            "method_invocation" => inspect(java, types, call),
            "object_creation_expression" => password_md5(java, types, call),
            _ => None,
        })
        .collect()
}

fn password_md5<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    const SPRING_USER: &str = "org.springframework.security.core.userdetails.User";
    if !super::transport::constructor_of(java, types, call, SPRING_USER) {
        return None;
    }
    let args: Vec<_> = super::transport::arguments(call)?.collect();
    if !matches!(args.len(), 3 | 7) {
        return None;
    }
    let password = super::transport::local_origin(java, args[1], false)?.0;
    let digest = md5_encoding(java, types, password)?;
    let mut anchor = java.location(call.child_by_field_name("type")?);
    anchor.snippet = "Spring Security user with an MD5-encoded password".into();
    let mut evidence = java.location(digest);
    evidence.snippet = "MD5 password encoding selected here".into();
    Some(PASSWORD_MD5.finding(anchor, vec![evidence]))
}

fn md5_encoding<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    password: Node<'tree>,
) -> Option<Node<'tree>> {
    if password.kind() != "method_invocation" {
        return None;
    }
    let receiver = password.child_by_field_name("object")?;
    let input = super::transport::one_argument(password)?;
    match java.field(password, "name")? {
        "md5Hex" if jdk::standard_receiver(java, types, receiver, COMMONS_DIGEST) => {
            password.child_by_field_name("name")
        }
        "formatHex"
            if receiver.kind() == "method_invocation"
                && java.field(receiver, "name") == Some("of")
                && super::transport::arguments(receiver)?.next().is_none()
                && jdk::standard_receiver(
                    java,
                    types,
                    receiver.child_by_field_name("object")?,
                    "java.util.HexFormat",
                ) =>
        {
            let digest = super::transport::local_origin(java, input, false)?.0;
            if digest.kind() != "method_invocation"
                || java.field(digest, "name") != Some("digest")
                || super::transport::one_argument(digest).is_none()
            {
                return None;
            }
            let factory =
                super::transport::local_origin(java, digest.child_by_field_name("object")?, true)?
                    .0;
            if factory.kind() != "method_invocation"
                || java.field(factory, "name") != Some("getInstance")
                || !jdk::standard_receiver(
                    java,
                    types,
                    factory.child_by_field_name("object")?,
                    MESSAGE_DIGEST,
                )
            {
                return None;
            }
            let algorithm = super::transport::one_argument(factory)?;
            jdk::literal(java, algorithm)?
                .eq_ignore_ascii_case("MD5")
                .then_some(algorithm)
        }
        _ => None,
    }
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
    fn md5_password_check_requires_the_bound_spring_user_password_slot() {
        let workspace = tempfile::tempdir().unwrap();
        let path = "Users.java";
        let source = r#"import java.security.MessageDigest;
import java.util.HexFormat;
import org.apache.commons.codec.digest.DigestUtils;
import org.springframework.security.core.userdetails.User;
class Users {
    void provision(String name, String password, java.util.List authorities) throws Exception {
        new User(name, DigestUtils.md5Hex(password), authorities);
        var md5 = MessageDigest.getInstance("MD5");
        var encoded = HexFormat.of().formatHex(md5.digest(password.getBytes()));
        new User(name, encoded, authorities);
        new User(name, DigestUtils.sha256Hex(password), authorities);
        new User(DigestUtils.md5Hex(name), password, authorities);
        System.out.println(DigestUtils.md5Hex(name));
    }
}
"#;
        std::fs::write(workspace.path().join(path), source).unwrap();
        let findings = super::super::run(workspace.path(), &[path.into()]);
        let lines: Vec<_> = findings
            .iter()
            .filter(|item| item.source.rule_id.as_deref() == Some(PASSWORD_MD5.id))
            .map(|item| item.location.range.start_line)
            .collect();
        assert_eq!(lines, [7, 10]);
    }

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
