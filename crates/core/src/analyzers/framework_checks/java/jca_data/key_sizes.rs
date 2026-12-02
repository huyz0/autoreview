use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    adjacent, arguments, call_receiver, children, expression_statement, jdk, only_child,
    references, stable_local, Hierarchy, Java, Rule,
};

pub(in crate::analyzers::framework_checks) const RSA_KEY_SIZE_RULE: Rule = Rule {
    id: "java-rsa-key-size-below-2048",
    category: "security",
    subcategories: &["crypto.key-management"],
    title: "Java RSA key generator requests fewer than 2048 bits",
    message: "Generate RSA keys with a modulus of at least 2048 bits and follow any stricter requirements of your deployment.",
    reference: "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final",
};

pub(in crate::analyzers::framework_checks) const BLOWFISH_KEY_SIZE_RULE: Rule = Rule {
    id: "java-blowfish-key-size-below-128",
    title: "Java Blowfish key generator requests fewer than 128 bits",
    message: "Prefer a supported modern authenticated cipher. For unavoidable Blowfish compatibility, avoid generating keys shorter than 128 bits.",
    reference: "https://docs.oracle.com/en/java/javase/25/security/oracle-providers.html",
    ..RSA_KEY_SIZE_RULE
};

pub(super) fn inspect<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    call: Node<'t>,
) -> Option<AgentFinding> {
    let (owner, algorithm, provider, generate, rule) = match java.field(call, "name")? {
        "initialize" => (
            "java.security.KeyPairGenerator",
            "RSA",
            "SunRsaSign",
            "generateKeyPair",
            &RSA_KEY_SIZE_RULE,
        ),
        "init" => (
            "javax.crypto.KeyGenerator",
            "Blowfish",
            "SunJCE",
            "generateKey",
            &BLOWFISH_KEY_SIZE_RULE,
        ),
        _ => return None,
    };

    let receiver = call.child_by_field_name("object")?;
    let parameters = arguments(call)?;
    if parameters.len() > 2 {
        return None;
    }
    let size = bit_count(java, *parameters.first()?)?;
    let weak = if algorithm == "RSA" {
        (512..2048).contains(&size)
    } else {
        (32..128).contains(&size) && size % 8 == 0
    };
    if !weak {
        return None;
    }

    let statement = call.parent()?;
    if expression_statement(statement) != Some(call) {
        return None;
    }
    let (factory, declared_type) = stable_local(java, receiver, statement)?;
    if java.text(declared_type) != "var" && !jdk::type_name_is(java, types, declared_type, owner) {
        return None;
    }
    let factory_receiver = call_receiver(java, factory, "getInstance")?;
    let configuration = arguments(factory)?;
    let name = jdk::literal(java, *configuration.first()?)?;
    if !name.eq_ignore_ascii_case(algorithm)
        || !jdk::standard_receiver(java, types, factory_receiver, owner)
        || configuration.len() > 2
        || configuration
            .get(1)
            .is_some_and(|node| jdk::literal(java, *node) != Some(provider))
    {
        return None;
    }

    let name = java.text(receiver);
    if parameters
        .iter()
        .skip(1)
        .any(|parameter| references(java, *parameter, name))
        || subsequent_use(java, statement, name)
            .is_some_and(|next| !generates_key(java, next, name, generate))
    {
        return None;
    }

    let mut finding = rule.finding(java.location(call), vec![java.location(factory)]);
    if let Some(metadata) = &mut finding.meta {
        metadata.insert("cwe".into(), serde_json::json!(["CWE-326"]));
    }
    Some(finding)
}

fn bit_count(java: &Java<'_>, mut literal: Node<'_>) -> Option<u32> {
    while literal.kind() == "parenthesized_expression" {
        literal = only_child(literal)?;
    }
    let (digits, radix) = match literal.kind() {
        "decimal_integer_literal" => (java.text(literal), 10),
        "hex_integer_literal" => (java.text(literal).get(2..)?, 16),
        "octal_integer_literal" => (java.text(literal).get(1..)?, 8),
        "binary_integer_literal" => (java.text(literal).get(2..)?, 2),
        _ => return None,
    };
    u32::from_str_radix(&digits.replace('_', ""), radix).ok()
}

fn subsequent_use<'t>(java: &Java<'t>, statement: Node<'t>, name: &str) -> Option<Node<'t>> {
    let next = adjacent(statement, Node::next_named_sibling)?;
    std::iter::successors(Some(next), |node| adjacent(*node, Node::next_named_sibling))
        .find(|node| references(java, *node, name))
}

fn generates_key(java: &Java<'_>, statement: Node<'_>, name: &str, method: &str) -> bool {
    let value = match statement.kind() {
        "expression_statement" | "return_statement" => only_child(statement),
        "local_variable_declaration" => {
            let mut bindings =
                children(statement).filter(|node| node.kind() == "variable_declarator");
            let first = bindings.next();
            if bindings.next().is_some() {
                return false;
            }
            first.and_then(|binding| binding.child_by_field_name("value"))
        }
        _ => None,
    };
    let Some(value) = value else {
        return false;
    };
    let receiver = call_receiver(java, value, method).or_else(|| {
        if method == "generateKeyPair" {
            call_receiver(java, value, "genKeyPair")
        } else {
            None
        }
    });
    receiver.is_some_and(|receiver| receiver.kind() == "identifier" && java.text(receiver) == name)
        && arguments(value).is_some_and(|arguments| arguments.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_effective_jca_key_sizes_from_the_matching_standard_generator() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
class KeySizes {
    KeyPair rsa(SecureRandom random) throws Exception {
        var generator = KeyPairGenerator.getInstance("rsa", "SunRsaSign");
        generator.initialize(1_024, random); // rsa
        return generator.genKeyPair();
    }
    SecretKey blowfish() throws Exception {
        var generator = javax.crypto.KeyGenerator.getInstance("Blowfish");
        generator.init(0x40); // blowfish
        SecretKey key = generator.generateKey();
        generator.init(128);
        return key;
    }
    KeyPair superseded() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        generator.initialize(2048);
        return generator.generateKeyPair();
    }
    KeyPair supported() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }
    SecretKey dynamic(SecureRandom random, int bits) throws Exception {
        var generator = KeyGenerator.getInstance("Blowfish");
        generator.init(bits, random);
        return generator.generateKey();
    }
    SecretKey alternate(String provider) throws Exception {
        var generator = KeyGenerator.getInstance("Blowfish", provider);
        generator.init(64);
        return generator.generateKey();
    }
    void invalid() throws Exception {
        var generator = KeyGenerator.getInstance("Blowfish");
        generator.init(127);
    }
    void replaced(KeyPairGenerator replacement) throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator = replacement;
        generator.initialize(1024);
    }
}
"#;
        std::fs::write(directory.path().join("KeySizes.java"), source).unwrap();
        let findings = crate::run_framework_checks(directory.path(), &["KeySizes.java".into()]);
        let actual: Vec<_> = findings
            .iter()
            .filter_map(|finding| {
                let id = finding.source.rule_id.as_deref()?;
                if ![RSA_KEY_SIZE_RULE.id, BLOWFISH_KEY_SIZE_RULE.id].contains(&id) {
                    return None;
                }
                let [factory] = finding.related_locations.as_deref()? else {
                    return None;
                };
                Some((
                    id,
                    finding.location.range.start_line,
                    factory.range.start_line,
                ))
            })
            .collect();
        let marker = |name: &str| {
            (source
                .lines()
                .position(|line| line.ends_with(name))
                .unwrap()
                + 1) as u32
        };
        let rsa = marker("// rsa");
        let blowfish = marker("// blowfish");
        assert_eq!(
            actual,
            [
                (RSA_KEY_SIZE_RULE.id, rsa, rsa - 1),
                (BLOWFISH_KEY_SIZE_RULE.id, blowfish, blowfish - 1),
            ]
        );
    }
}
