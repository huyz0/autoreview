use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{bindings, children, descendants, jdk, Hierarchy, Java};
use crate::analyzers::framework_checks::Rule;

mod key_sizes;
pub(in crate::analyzers::framework_checks) use key_sizes::{
    BLOWFISH_KEY_SIZE_RULE, RSA_KEY_SIZE_RULE,
};

const CIPHER: &str = "javax.crypto.Cipher";
const NULL_CIPHER: &str = "javax.crypto.NullCipher";
const MESSAGE_DIGEST: &str = "java.security.MessageDigest";
const STRING_BUILDER: &str = "java.lang.StringBuilder";

pub(in crate::analyzers::framework_checks) const NULL_CIPHER_RULE: Rule = Rule {
    id: "java-null-cipher-encryption",
    category: "security",
    subcategories: &["crypto.algorithm"],
    title: "Java NullCipher leaves data unchanged in encryption mode",
    message: "Use a cipher that encrypts the data. NullCipher returns the input bytes unchanged even after initialization in ENCRYPT_MODE.",
    reference: "https://docs.oracle.com/en/java/javase/25/docs/api/java.base/javax/crypto/NullCipher.html",
};

pub(in crate::analyzers::framework_checks) const DIGEST_HEX_RULE: Rule = Rule {
    id: "java-digest-hex-missing-byte-padding",
    category: "bug",
    subcategories: &["crypto.encoding"],
    title: "Java digest hex encoding omits fixed-width byte padding",
    message: "Encode the digest with HexFormat.formatHex on Java 17 or later, or produce exactly two hex digits per byte. Variable-width digits make different byte sequences encode to the same string.",
    reference: "https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/util/HexFormat.html",
};

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|node| !node.has_error())
        .filter_map(|node| match node.kind() {
            "method_invocation" if java.field(node, "name") == Some("doFinal") => {
                null_cipher(java, types, node)
            }
            "method_invocation" => key_sizes::inspect(java, types, node),
            "enhanced_for_statement" => digest_hex(java, types, node),
            _ => None,
        })
        .collect()
}

fn null_cipher<'t>(java: &Java<'t>, types: &Hierarchy, call: Node<'t>) -> Option<AgentFinding> {
    let receiver = call.child_by_field_name("object")?;
    let input = arguments(call)?;
    if receiver.kind() != "identifier" || input.len() != 1 {
        return None;
    }
    let statement = returned_value_statement(call, java)?;
    let init_statement = adjacent(statement, Node::prev_named_sibling)?;
    let init = expression_statement(init_statement)?;
    if call_receiver(java, init, "init")
        .is_none_or(|other| other.kind() != "identifier" || java.text(other) != java.text(receiver))
    {
        return None;
    }
    let parameters = arguments(init)?;
    let mode = parameters.first()?;
    if !(2..=4).contains(&parameters.len())
        || mode.kind() != "field_access"
        || java.field(*mode, "field") != Some("ENCRYPT_MODE")
        || !jdk::standard_receiver(java, types, mode.child_by_field_name("object")?, CIPHER)
        || parameters[1..]
            .iter()
            .any(|parameter| references(java, *parameter, java.text(receiver)))
    {
        return None;
    }
    let (creation, _) = stable_local(java, receiver, init_statement)?;
    if !constructs(java, types, creation, NULL_CIPHER) || !arguments(creation)?.is_empty() {
        return None;
    }
    let mut finding = NULL_CIPHER_RULE.finding(
        java.location(call),
        vec![java.location(creation), java.location(init)],
    );
    if let Some(metadata) = &mut finding.meta {
        metadata.insert("cwe".into(), serde_json::json!(["CWE-327"]));
    }
    Some(finding)
}

fn digest_hex<'t>(java: &Java<'t>, types: &Hierarchy, loop_node: Node<'t>) -> Option<AgentFinding> {
    if java.field(loop_node, "type") != Some("byte") || loop_node.parent()?.kind() != "block" {
        return None;
    }
    let byte = loop_node.child_by_field_name("name")?;
    let data = loop_node.child_by_field_name("value")?;
    let (mut digest, data_type) = stable_local(java, data, loop_node)?;
    if !byte_array_type(java, data_type) {
        return None;
    }
    let mut related = Vec::new();
    if digest.kind() == "identifier" {
        let alias = digest.parent()?.parent()?;
        let (value, original_type) = stable_local(java, digest, alias)?;
        if !byte_array_type(java, original_type)
            || std::iter::successors(alias.next_named_sibling(), Node::next_named_sibling)
                .take_while(|statement| *statement != loop_node)
                .any(|statement| references(java, statement, java.text(digest)))
        {
            return None;
        }
        related.push(java.location(alias));
        digest = value;
    }
    let digest_receiver = call_receiver(java, digest, "digest")?;
    if arguments(digest)?.len() > 1 {
        return None;
    }
    let instance = if digest_receiver.kind() == "identifier" {
        let declaration = digest.parent()?.parent()?;
        let (instance, declared_type) = stable_local(java, digest_receiver, declaration)?;
        if java.text(declared_type) != "var"
            && !jdk::type_name_is(java, types, declared_type, MESSAGE_DIGEST)
        {
            return None;
        }
        instance
    } else {
        digest_receiver
    };
    let factory = call_receiver(java, instance, "getInstance")?;
    if !(1..=2).contains(&arguments(instance)?.len())
        || !jdk::standard_receiver(java, types, factory, MESSAGE_DIGEST)
    {
        return None;
    }

    let body = loop_node.child_by_field_name("body")?;
    let (append_statement, local) = if body.kind() == "block" {
        let mut statements = children(body).filter(|node| !node.is_extra());
        let first = statements.next()?;
        if let Some(second) = statements.next() {
            if first.kind() != "local_variable_declaration" || statements.next().is_some() {
                return None;
            }
            (second, Some(first))
        } else {
            (first, None)
        }
    } else {
        (body, None)
    };
    let append = expression_statement(append_statement)?;
    let builder = call_receiver(java, append, "append")?;
    let (builder_value, builder_type) = stable_local(java, builder, loop_node)?;
    if !constructs(java, types, builder_value, STRING_BUILDER)
        || !arguments(builder_value)?.is_empty()
        || (java.text(builder_type) != "var"
            && !jdk::type_name_is(java, types, builder_type, STRING_BUILDER))
    {
        return None;
    }
    let result = adjacent(loop_node, Node::next_named_sibling)?;
    let string = (result.kind() == "return_statement").then(|| only_child(result))??;
    let result_builder = call_receiver(java, string, "toString")?;
    if result_builder.kind() != "identifier"
        || java.text(result_builder) != java.text(builder)
        || !arguments(string)?.is_empty()
    {
        return None;
    }

    let appended = arguments(append)?;
    let [hex] = appended.as_slice() else {
        return None;
    };
    let hex = *hex;
    let method = java.field(hex, "name")?;
    let integer = call_receiver(java, hex, method)?;
    if !jdk::standard_receiver(java, types, integer, "java.lang.Integer") {
        return None;
    }
    let converted = arguments(hex)?;
    let value = match (method, converted.as_slice()) {
        ("toHexString", [value]) => *value,
        ("toUnsignedString", [value, radix])
            if radix.kind() == "decimal_integer_literal" && java.text(*radix) == "16" =>
        {
            *value
        }
        _ => return None,
    };
    if let Some(local) = local {
        if value.kind() != "identifier" || java.text(value) == java.text(byte) {
            return None;
        }
        let (initializer, declared_type) = stable_local(java, value, append_statement)?;
        if initializer.parent()?.parent()? != local
            || !matches!(java.text(declared_type), "int" | "var")
            || !unformatted_byte(java, types, initializer, byte)
        {
            return None;
        }
        related.push(java.location(local));
    } else if !unformatted_byte(java, types, value, byte) {
        return None;
    }
    related.insert(0, java.location(digest));
    Some(DIGEST_HEX_RULE.finding(java.location(hex), related))
}

fn byte_array_type(java: &Java<'_>, data_type: Node<'_>) -> bool {
    java.text(data_type) == "var"
        || data_type.kind() == "array_type"
            && java.field(data_type, "element") == Some("byte")
            && java.field(data_type, "dimensions") == Some("[]")
}

fn unformatted_byte<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    value: Node<'tree>,
    byte: Node<'tree>,
) -> bool {
    let is_byte =
        |node: Node<'_>| node.kind() == "identifier" && java.text(node) == java.text(byte);
    let is_mask = |node: Node<'_>| {
        node.kind() == "hex_integer_literal" && java.text(node).eq_ignore_ascii_case("0xff")
            || node.kind() == "decimal_integer_literal" && java.text(node) == "255"
    };
    let mut value = value;
    while value.kind() == "parenthesized_expression" {
        let Some(child) = only_child(value) else {
            return false;
        };
        value = child;
    }
    if value.kind() == "method_invocation" {
        return call_receiver(java, value, "toUnsignedInt").is_some_and(|receiver| {
            jdk::standard_receiver(java, types, receiver, "java.lang.Byte")
                && arguments(value).is_some_and(
                    |parts| matches!(parts.as_slice(), [argument] if is_byte(*argument)),
                )
        });
    }
    is_byte(value)
        || (value.kind() == "binary_expression"
            && java.field(value, "operator") == Some("&")
            && value
                .child_by_field_name("left")
                .zip(value.child_by_field_name("right"))
                .is_some_and(|(left, right)| {
                    (is_byte(left) && is_mask(right)) || (is_mask(left) && is_byte(right))
                }))
}

fn constructs<'t>(java: &Java<'t>, types: &Hierarchy, node: Node<'t>, expected: &str) -> bool {
    node.kind() == "object_creation_expression"
        && !children(node).any(|part| part.kind() == "class_body")
        && node
            .child_by_field_name("type")
            .is_some_and(|name| jdk::type_name_is(java, types, name, expected))
}

fn stable_local<'t>(
    java: &Java<'t>,
    reference: Node<'t>,
    statement: Node<'t>,
) -> Option<(Node<'t>, Node<'t>)> {
    if reference.kind() != "identifier" || statement.parent()?.kind() != "block" {
        return None;
    }
    let name = java.text(reference);
    let (binding, declared_type) = bindings::visible_value(java, reference, name)?;
    let declaration = binding.parent()?;
    if declaration.kind() != "local_variable_declaration"
        || declaration.parent() != statement.parent()
        || children(declaration)
            .filter(|node| node.kind() == "variable_declarator")
            .count()
            != 1
    {
        return None;
    }
    let mut previous = adjacent(statement, Node::prev_named_sibling)?;
    while previous != declaration {
        if references(java, previous, name) {
            return None;
        }
        previous = adjacent(previous, Node::prev_named_sibling)?;
    }
    Some((binding.child_by_field_name("value")?, declared_type))
}

fn references(java: &Java<'_>, node: Node<'_>, name: &str) -> bool {
    std::iter::once(node)
        .chain(descendants(node))
        .any(|part| part.kind() == "identifier" && java.text(part) == name)
}

fn adjacent<'t>(node: Node<'t>, advance: fn(&Node<'t>) -> Option<Node<'t>>) -> Option<Node<'t>> {
    std::iter::successors(advance(&node), advance).find(|sibling| !sibling.is_extra())
}

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = children(node).filter(|part| !part.is_extra());
    let part = parts.next()?;
    parts.next().is_none().then_some(part)
}

fn returned_value_statement<'t>(call: Node<'t>, java: &Java<'t>) -> Option<Node<'t>> {
    let parent = call.parent()?;
    if parent.kind() == "return_statement" {
        return Some(parent);
    }
    if parent.kind() != "variable_declarator" || parent.child_by_field_name("value") != Some(call) {
        return None;
    }
    let statement = parent.parent()?;
    if statement.kind() != "local_variable_declaration" {
        return None;
    }
    let returned = adjacent(statement, Node::next_named_sibling)?;
    if returned.kind() != "return_statement" {
        return None;
    }
    let value = only_child(returned)?;
    (value.kind() == "identifier"
        && bindings::visible_value(java, value, java.text(value)).map(|(binding, _)| binding)
            == Some(parent))
    .then_some(statement)
}

fn expression_statement(node: Node<'_>) -> Option<Node<'_>> {
    (node.kind() == "expression_statement").then(|| only_child(node))?
}

fn call_receiver<'t>(java: &Java<'t>, call: Node<'t>, method: &str) -> Option<Node<'t>> {
    (call.kind() == "method_invocation" && java.field(call, "name") == Some(method))
        .then(|| call.child_by_field_name("object"))?
}

fn arguments(node: Node<'_>) -> Option<Vec<Node<'_>>> {
    Some(
        children(node.child_by_field_name("arguments")?)
            .filter(|argument| !argument.is_extra())
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_null_cipher_encryption_and_digest_byte_encoding() {
        let directory = tempfile::tempdir().unwrap();
        let source = r#"import javax.crypto.Cipher;
import javax.crypto.NullCipher;
import java.security.MessageDigest;
import java.security.Key;
class Crypto {
    byte[] encrypt(byte[] input, Key key) throws Exception {
        Cipher cipher = new NullCipher();
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(input);
    }
    byte[] replaces(byte[] input, Key key) throws Exception {
        Cipher cipher = new NullCipher();
        cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(input);
    }
    byte[] copy(byte[] input, Key key) throws Exception {
        Cipher cipher = new NullCipher();
        cipher.init(Cipher.DECRYPT_MODE, key);
        return cipher.doFinal(input);
    }
    byte[] guarded(byte[] input, Key key, boolean b) throws Exception {
        Cipher cipher = new NullCipher();
        if (b) cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(input);
    }
    String digest(byte[] input) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] bytes = digest.digest(input);
        StringBuilder output = new StringBuilder();
        for (byte b : bytes) output.append(Integer.toHexString(b & 0xff));
        return output.toString();
    }
    String padding(byte[] input) throws Exception {
        var digest = MessageDigest.getInstance("SHA-256");
        var bytes = digest.digest(input);
        var output = new StringBuilder();
        for (byte b : bytes) {
            if (b >= 0 && b < 16) output.append('0');
            output.append(Integer.toHexString(b & 0xff));
        }
        return output.toString();
    }
    String separate(byte[] input, byte[] unrelated) throws Exception {
        var bytes = MessageDigest.getInstance("SHA-256").digest(input);
        var output = new StringBuilder();
        for (byte b : unrelated) output.append(Integer.toHexString(b));
        return output.toString();
    }
    void ignored(byte[] input, Key key) throws Exception {
        Cipher cipher = new NullCipher();
        cipher.init(Cipher.ENCRYPT_MODE, key);
        cipher.doFinal(input);
    }
    byte[] unused(byte[] input, Key key) throws Exception {
        Cipher cipher = new NullCipher();
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] result = cipher.doFinal(input);
        return input;
    }
    byte[] assigned(byte[] input, Key key) throws Exception {
        Cipher cipher = new NullCipher();
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] result = cipher.doFinal(input);
        return result;
    }
}
"#;
        let custom = r#"import javax.crypto.Cipher;
import java.security.Key;
class Custom {
    static class NullCipher { }
    void unsupported(byte[] input, Key key) {
        var cipher = new NullCipher();
        cipher.init(Cipher.ENCRYPT_MODE, key);
        cipher.doFinal(input);
    }
}
"#;
        for (path, content) in [("Crypto.java", source), ("Custom.java", custom)] {
            std::fs::write(directory.path().join(path), content).unwrap();
        }
        let results = crate::run_framework_checks(
            directory.path(),
            &["Crypto.java".into(), "Custom.java".into()],
        );
        let actual: Vec<_> = results
            .iter()
            .filter_map(|finding| {
                let id = finding.source.rule_id.as_deref()?;
                if ![NULL_CIPHER_RULE.id, DIGEST_HEX_RULE.id].contains(&id) {
                    return None;
                }
                let related: Vec<_> = finding
                    .related_locations
                    .as_ref()?
                    .iter()
                    .map(|site| site.range.start_line)
                    .collect();
                Some((
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                    id,
                    related,
                ))
            })
            .collect();
        assert_eq!(
            actual,
            [
                ("Crypto.java", 9, NULL_CIPHER_RULE.id, vec![7, 8]),
                ("Crypto.java", 31, DIGEST_HEX_RULE.id, vec![29]),
                ("Crypto.java", 64, NULL_CIPHER_RULE.id, vec![62, 63]),
            ]
        );
    }
}
