use tree_sitter::Node;

use super::{children, descendants, location, plain_string, text, AgentFinding, Rule};

pub(in crate::analyzers::framework_checks) const KOTLIN_NULL_CIPHER: Rule = Rule {
    id: "kotlin-null-cipher-encryption",
    category: "security",
    subcategories: &["crypto.algorithm"],
    title: "Kotlin NullCipher leaves data unchanged in encryption mode",
    message: "Use a cipher that encrypts the data. NullCipher returns the input bytes unchanged even after initialization in ENCRYPT_MODE.",
    reference: "https://docs.oracle.com/en/java/javase/25/docs/api/java.base/javax/crypto/NullCipher.html",
};

pub(in crate::analyzers::framework_checks) const KOTLIN_DIGEST_HEX: Rule = Rule {
    id: "kotlin-digest-hex-missing-byte-padding",
    category: "correctness",
    subcategories: &["crypto.encoding"],
    title: "Kotlin digest hex encoding omits fixed-width byte padding",
    message: "Produce exactly two hex digits per byte, for example with ByteArray.toHexString on Kotlin 2.2 or later. Variable-width digits can make different byte sequences encode to the same string.",
    reference: "https://kotlinlang.org/api/core/kotlin-stdlib/kotlin.text/to-hex-string.html",
};

pub(in crate::analyzers::framework_checks) const KOTLIN_RSA_KEY_SIZE: Rule = Rule {
    id: "kotlin-rsa-key-size-below-2048",
    category: "security",
    subcategories: &["crypto.key-management"],
    title: "Kotlin RSA key generator requests fewer than 2048 bits",
    message: "Generate RSA keys with a modulus of at least 2048 bits and follow any stricter requirements of your deployment.",
    reference: "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final",
};

pub(in crate::analyzers::framework_checks) const KOTLIN_COMMONS_DIGEST: Rule = Rule {
    id: "kotlin-commons-digest-weak-algorithm",
    category: "security",
    subcategories: &["crypto.algorithm"],
    title: "Kotlin selects an MD5 or SHA-1 digest from Commons Codec",
    message: "Use a modern digest such as SHA-256 when this hash must resist collisions.",
    reference: "https://commons.apache.org/proper/commons-codec/apidocs/org/apache/commons/codec/digest/DigestUtils.html",
};

pub(super) fn inspect<'s>(
    path: &str,
    source: &'s str,
    root: Node<'_>,
    resolve: &impl Fn(&'s str) -> Option<&'s str>,
) -> Vec<AgentFinding> {
    let context = Context {
        path,
        source,
        resolve,
    };
    descendants(root)
        .filter(|node| !node.has_error())
        .filter_map(|node| match node.kind() {
            "return_expression" => context.null_cipher(node),
            "for_statement" => context.digest_hex(node),
            "call_expression" => context
                .rsa_size(node)
                .or_else(|| context.commons_digest(node)),
            _ => None,
        })
        .collect()
}

struct Context<'a, 's, Resolver> {
    path: &'a str,
    source: &'s str,
    resolve: &'a Resolver,
}

impl<'s, Resolver: Fn(&'s str) -> Option<&'s str>> Context<'_, 's, Resolver> {
    fn text(&self, node: Node<'_>) -> &'s str {
        text(node, self.source)
    }

    fn owner(&self, node: Node<'_>, qualified: &str) -> bool {
        (self.resolve)(self.text(node)) == Some(qualified)
    }

    fn same_identifier(&self, node: Node<'_>, name: Node<'_>) -> bool {
        node.kind() == "identifier"
            && self.text(node).trim_matches('`') == self.text(name).trim_matches('`')
    }

    fn rsa_size(&self, init: Node<'_>) -> Option<AgentFinding> {
        const OWNER: &str = "java.security.KeyPairGenerator";
        if init.parent()?.kind() != "block" {
            return None;
        }
        let (generator, arguments) = self.method(init, "initialize")?;
        let size = bit_count(*arguments.first()?, self.source)?;
        if !(512..2048).contains(&size) || arguments.len() > 2 {
            return None;
        }
        if arguments
            .get(1)
            .is_some_and(|node| non_byte_literal(*node) || self.references(*node, generator))
        {
            return None;
        }
        let (name, declared_type, factory) = local_binding(previous(init)?)?;
        if !self.same_identifier(generator, name)
            || declared_type.is_some_and(|ty| !self.owner(ty, OWNER))
        {
            return None;
        }
        let (owner, arguments) = self.method(factory, "getInstance")?;
        if !self.owner(owner, OWNER)
            || !plain_string(*arguments.first()?, self.source)?.eq_ignore_ascii_case("RSA")
            || arguments.len() > 2
            || arguments
                .get(1)
                .is_some_and(|provider| plain_string(*provider, self.source) != Some("SunRsaSign"))
        {
            return None;
        }
        let next_use = std::iter::successors(adjacent(init, Node::next_named_sibling), |node| {
            adjacent(*node, Node::next_named_sibling)
        })
        .find(|node| self.references(*node, generator));
        if next_use.is_some_and(|node| !self.generates_pair(node, generator)) {
            return None;
        }
        let mut finding = KOTLIN_RSA_KEY_SIZE.finding(
            location(self.path, init, self.source),
            vec![location(self.path, factory, self.source)],
        );
        if let Some(metadata) = &mut finding.meta {
            metadata.insert("cwe".into(), serde_json::json!(["CWE-326"]));
        }
        Some(finding)
    }

    fn references(&self, node: Node<'_>, name: Node<'_>) -> bool {
        self.same_identifier(node, name)
            || descendants(node).any(|descendant| self.same_identifier(descendant, name))
    }

    fn generates_pair(&self, node: Node<'_>, name: Node<'_>) -> bool {
        let expression = match node.kind() {
            "call_expression" => Some(node),
            "return_expression" => only_child(node),
            "property_declaration" => local_binding(node).map(|(_, _, initializer)| initializer),
            _ => None,
        };
        expression.is_some_and(|expression| {
            self.method(expression, "generateKeyPair")
                .or_else(|| self.method(expression, "genKeyPair"))
                .is_some_and(|(receiver, arguments)| {
                    self.same_identifier(receiver, name) && arguments.is_empty()
                })
        })
    }

    fn commons_digest(&self, expression: Node<'_>) -> Option<AgentFinding> {
        const OWNER: &str = "org.apache.commons.codec.digest.DigestUtils";
        let (callee, args) = call(expression)?;
        if !args.is_empty() {
            return None;
        }
        let owner = (self.resolve)(self.text(callee));
        let imported_factory = owner.is_some_and(|owner| {
            matches!(
                owner,
                "org.apache.commons.codec.digest.DigestUtils.getMd5Digest"
                    | "org.apache.commons.codec.digest.DigestUtils.getSha1Digest"
            )
        });
        let qualified_factory = ["getMd5Digest", "getSha1Digest"].into_iter().any(|member| {
            self.member(callee, member)
                .is_some_and(|node| self.owner(node, OWNER))
        });
        if !imported_factory && !qualified_factory {
            return None;
        }
        let mut finding =
            KOTLIN_COMMONS_DIGEST.finding(location(self.path, expression, self.source), Vec::new());
        if let Some(metadata) = &mut finding.meta {
            metadata.insert("cwe".into(), serde_json::json!(["CWE-327"]));
        }
        Some(finding)
    }

    fn null_cipher(&self, returned: Node<'_>) -> Option<AgentFinding> {
        if returned.parent()?.kind() != "block" || returned.child_by_field_name("label").is_some() {
            return None;
        }
        let output = only_child(returned)?;
        let (receiver, arguments) = self.method(output, "doFinal")?;
        let [input] = arguments.as_slice() else {
            return None;
        };
        if non_byte_literal(*input) {
            return None;
        }

        let init = previous(returned)?;
        let (init_receiver, parameters) = self.method(init, "init")?;
        if !self.same_identifier(init_receiver, receiver)
            || !(2..=4).contains(&parameters.len())
            || !self.owner(
                self.member(parameters[0], "ENCRYPT_MODE")?,
                "javax.crypto.Cipher",
            )
        {
            return None;
        }
        let (binding, creation) = binding(previous(init)?)?;
        if !self.same_identifier(receiver, binding) {
            return None;
        }
        let (callee, arguments) = call(creation)?;
        if !arguments.is_empty() || !self.owner(callee, "javax.crypto.NullCipher") {
            return None;
        }

        let mut finding = KOTLIN_NULL_CIPHER.finding(
            location(self.path, output, self.source),
            vec![
                location(self.path, creation, self.source),
                location(self.path, init, self.source),
            ],
        );
        if let Some(metadata) = &mut finding.meta {
            metadata.insert("cwe".into(), serde_json::json!(["CWE-327"]));
        }
        Some(finding)
    }

    fn digest_hex(&self, loop_node: Node<'_>) -> Option<AgentFinding> {
        if loop_node.parent()?.kind() != "block" {
            return None;
        }
        let nodes: Vec<_> = semantic_children(loop_node).collect();
        let [variable, data, body] = nodes.as_slice() else {
            return None;
        };
        if variable.kind() != "variable_declaration" || data.kind() != "identifier" {
            return None;
        }
        let byte = only_child(*variable).filter(|node| node.kind() == "identifier")?;
        let append = if body.kind() == "block" {
            only_child(*body)?
        } else {
            *body
        };
        let (builder, appended) = self.method(append, "append")?;
        let [hex] = appended.as_slice() else {
            return None;
        };
        let (integer, converted) = self.method(*hex, "toHexString")?;
        let [value] = converted.as_slice() else {
            return None;
        };
        if !self.owner(integer, "java.lang.Integer") || !self.masked_byte(*value, byte) {
            return None;
        }
        let result = adjacent(loop_node, Node::next_named_sibling)
            .filter(|node| node.kind() == "return_expression")?;
        let (result_builder, arguments) = self.method(only_child(result)?, "toString")?;
        if !arguments.is_empty() || !self.same_identifier(result_builder, builder) {
            return None;
        }
        let prior = previous(loop_node)?;
        let first = binding(previous(prior)?)?;
        let second = binding(prior)?;
        let ((data_name, digest), (builder_name, builder_value)) =
            if self.same_identifier(*data, first.0) {
                (first, second)
            } else {
                (second, first)
            };
        if !self.same_identifier(*data, data_name)
            || !self.same_identifier(builder, builder_name)
            || self.same_identifier(byte, builder_name)
            || self.same_identifier(*data, builder_name)
        {
            return None;
        }
        let (constructor, args) = call(builder_value)?;
        if !args.is_empty() || !self.owner(constructor, "java.lang.StringBuilder") {
            return None;
        }
        let (instance, args) = self.method(digest, "digest")?;
        if args.len() > 1 || args.first().is_some_and(|node| non_byte_literal(*node)) {
            return None;
        }
        let (factory, args) = self.method(instance, "getInstance")?;
        if !(1..=2).contains(&args.len()) || !self.owner(factory, "java.security.MessageDigest") {
            return None;
        }
        Some(KOTLIN_DIGEST_HEX.finding(
            location(self.path, *hex, self.source),
            vec![
                location(self.path, digest, self.source),
                location(self.path, builder_value, self.source),
                location(self.path, *data, self.source),
                location(self.path, result, self.source),
            ],
        ))
    }

    fn masked_byte(&self, expression: Node<'_>, expected_byte: Node<'_>) -> bool {
        let value = if expression.kind() == "parenthesized_expression" {
            let Some(value) = only_child(expression) else {
                return false;
            };
            value
        } else {
            expression
        };
        if value.kind() != "infix_expression" {
            return false;
        }
        let parts: Vec<_> = semantic_children(value).collect();
        let [byte, op, mask] = parts.as_slice() else {
            return false;
        };
        self.text(*op) == "and"
            && self.text(*mask).eq_ignore_ascii_case("0xff")
            && self.method(*byte, "toInt").is_some_and(|(receiver, args)| {
                args.is_empty() && self.same_identifier(receiver, expected_byte)
            })
    }

    fn member<'t>(&self, expression: Node<'t>, member: &str) -> Option<Node<'t>> {
        if expression.kind() != "navigation_expression" || expression.child(1)?.kind() != "." {
            return None;
        }
        let mut parts = semantic_children(expression);
        let receiver = parts.next()?;
        let name = parts.next()?;
        (parts.next().is_none() && self.text(name) == member).then_some(receiver)
    }

    fn method<'t>(&self, expression: Node<'t>, name: &str) -> Option<(Node<'t>, Vec<Node<'t>>)> {
        let (callee, args) = call(expression)?;
        Some((self.member(callee, name)?, args))
    }
}

fn semantic_children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|child| !child.is_extra())
}

fn non_byte_literal(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "string_literal"
            | "multiline_string_literal"
            | "character_literal"
            | "number_literal"
            | "float_literal"
            | "true"
            | "false"
            | "null"
    )
}

fn only_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut children = semantic_children(node);
    let child = children.next()?;
    children.next().is_none().then_some(child)
}

pub(super) fn previous(node: Node<'_>) -> Option<Node<'_>> {
    adjacent(node, Node::prev_named_sibling)
}

fn adjacent<'t>(
    node: Node<'t>,
    sibling: impl Fn(&Node<'t>) -> Option<Node<'t>>,
) -> Option<Node<'t>> {
    let mut next = sibling(&node)?;
    while next.is_extra() {
        next = sibling(&next)?;
    }
    Some(next)
}

fn call(node: Node<'_>) -> Option<(Node<'_>, Vec<Node<'_>>)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let mut parts = semantic_children(node);
    let callee = parts.next()?;
    let arguments = parts
        .next()
        .filter(|node| node.kind() == "value_arguments")?;
    if parts.next().is_some() {
        return None;
    }
    let arguments = semantic_children(arguments)
        .map(|arg| {
            (arg.kind() == "value_argument")
                .then(|| only_child(arg))
                .flatten()
        })
        .collect::<Option<Vec<_>>>()?;
    Some((callee, arguments))
}

fn binding(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let (name, ty, value) = local_binding(node)?;
    ty.is_none().then_some((name, value))
}

pub(super) fn local_binding(node: Node<'_>) -> Option<(Node<'_>, Option<Node<'_>>, Node<'_>)> {
    if node.kind() != "property_declaration" || node.child(0)?.kind() != "val" {
        return None;
    }
    let mut parts = semantic_children(node);
    let variable = parts
        .next()
        .filter(|node| node.kind() == "variable_declaration")?;
    let mut declaration = semantic_children(variable);
    let name = declaration
        .next()
        .filter(|node| node.kind() == "identifier")?;
    let ty = declaration.next();
    let initializer = parts.next()?;
    (declaration.next().is_none()
        && parts.next().is_none()
        && initializer.kind() == "call_expression")
        .then_some((name, ty, initializer))
}

fn bit_count(node: Node<'_>, source: &str) -> Option<u32> {
    let mut literal = node;
    while literal.kind() == "parenthesized_expression" {
        literal = only_child(literal)?;
    }
    if literal.kind() != "number_literal" {
        return None;
    }
    let digits = text(literal, source).replace('_', "");
    if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else if let Some(binary) = digits
        .strip_prefix("0b")
        .or_else(|| digits.strip_prefix("0B"))
    {
        u32::from_str_radix(binary, 2).ok()
    } else {
        digits.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kotlin_jca_checks_request_size_and_resolved_commons_factories() {
        let source = r#"import java.security.KeyPairGenerator as Generator
import org.apache.commons.codec.digest.DigestUtils as Codec
import org.apache.commons.codec.digest.DigestUtils.getSha1Digest as sha1Factory

fun direct() {
    val keys: Generator = Generator.getInstance("RSA", "SunRsaSign")
    keys.initialize(0x400) // rsa
    keys.generateKeyPair()
}

fun overridden() {
    val keys = Generator.getInstance("RSA")
    keys.initialize(1024)
    keys.initialize(2048)
    keys.generateKeyPair()
}

fun escaped() {
    val keys = Generator.getInstance("RSA")
    keys.initialize(1024)
    acquire(keys)
}

fun other(bits: Int) {
    val keys = Generator.getInstance("EC")
    keys.initialize(512)
    val rsa = Generator.getInstance("RSA")
    rsa.initialize(bits)
}

fun hashes() {
    Codec.getMd5Digest() // digest
    sha1Factory() // digest
    Codec.getSha256Digest()
}
"#;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Build.kt"), source).unwrap();
        let mut actual = crate::run_framework_checks(dir.path(), &["Build.kt".into()])
            .into_iter()
            .filter_map(|finding| {
                let id = finding.source.rule_id?;
                let marker = if id == KOTLIN_RSA_KEY_SIZE.id {
                    "rsa"
                } else if id == KOTLIN_COMMONS_DIGEST.id {
                    "digest"
                } else {
                    return None;
                };
                Some((finding.location.range.start_line, marker))
            })
            .collect::<Vec<_>>();
        actual.sort_unstable();
        let expected = source
            .lines()
            .enumerate()
            .filter_map(|(line, src)| {
                let (_, marker) = src.split_once(" // ")?;
                Some((line as u32 + 1, marker))
            })
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
    }

    #[test]
    fn resolves_returned_null_cipher_and_fixed_width_digest_context() {
        let source = r#"import javax.crypto.Cipher
import javax.crypto.NullCipher as Identity
import java.security.MessageDigest
import java.lang.Integer as JavaInteger
import java.lang.StringBuilder as JavaBuilder

fun encrypt(data: ByteArray, key: java.security.Key): ByteArray {
    val cipher = Identity()
    cipher.init(Cipher.ENCRYPT_MODE, key)
    return cipher.doFinal(data)
}
fun decrypt(data: ByteArray, key: java.security.Key): ByteArray {
    val cipher = Identity()
    cipher.init(Cipher.DECRYPT_MODE, key)
    return cipher.doFinal(data)
}
fun badDigest(data: ByteArray): String {
    val bytes = MessageDigest.getInstance("SHA-256").digest(data)
    val result = JavaBuilder()
    for (b in bytes) {
        result.append(JavaInteger.toHexString(b.toInt() and 0xff))
    }
    // Keep the same builder.
    return result.toString()
}
fun goodDigest(data: ByteArray): String {
    val bytes = MessageDigest.getInstance("SHA-256").digest(data)
    val result = JavaBuilder()
    for (b in bytes) {
        result.append("%02x".format(b))
    }
    return result.toString()
}
fun incompatible(key: java.security.Key): ByteArray {
    val cipher = Identity()
    cipher.init(Cipher.ENCRYPT_MODE, key)
    return cipher.doFinal("not bytes")
}"#;
        let mut parser =
            autoreview_langsupport::parser_for(autoreview_langsupport::Language::Kotlin).unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let findings = super::super::inspect("Crypto.kt", source, tree.root_node());
        let anchors: Vec<_> = findings
            .iter()
            .map(|finding| {
                (
                    finding.source.rule_id.as_deref(),
                    finding.location.range.start_line,
                )
            })
            .collect();
        assert_eq!(
            anchors,
            [
                (Some(KOTLIN_NULL_CIPHER.id), 10),
                (Some(KOTLIN_DIGEST_HEX.id), 21)
            ]
        );

        let shadowed = "import javax.crypto.*\nimport example.FakeCipher as `Cipher`\nfun demo() = Cipher.getInstance(\"DES\")";
        let tree = parser.parse(shadowed, None).unwrap();
        assert!(!tree.root_node().has_error());
        assert!(super::super::inspect("Crypto.kt", shadowed, tree.root_node()).is_empty());
    }
}
