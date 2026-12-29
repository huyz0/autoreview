use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    binding_initializer, binding_type, children, descendants, enclosing_method, expression_field,
    is_trivia, local_receiver, location, member_owner, strip_parens, text, Rule,
};

use super::names::{identifier, Names};

const CIPHER: Rule = Rule {
    id: "csharp-obsolete-symmetric-cipher",
    category: "security",
    subcategories: &["crypto.weak"],
    title: ".NET code creates a DES or RC2 cipher",
    message:
        "Use a supported authenticated encryption algorithm such as AES-GCM for new encryption.",
    reference:
        "https://learn.microsoft.com/en-us/dotnet/fundamentals/code-analysis/quality-rules/ca5351",
};

const KEY_EXCHANGE: Rule = Rule {
    id: "csharp-rsa-pkcs1-key-exchange-encryption",
    title: ".NET RSA key exchange uses PKCS#1 v1.5 encryption padding",
    message: "Use RSA-OAEP for new RSA key exchange and coordinate the padding change with the receiver.",
    reference: "https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.rsapkcs1keyexchangeformatter",
    ..CIPHER
};

const ECB: Rule = Rule {
    id: "csharp-symmetric-ecb-encrypt",
    title: ".NET code encrypts with ECB mode",
    message: "Use authenticated encryption with a fresh nonce per message, such as AES-GCM.",
    reference:
        "https://learn.microsoft.com/en-us/dotnet/fundamentals/code-analysis/quality-rules/ca5358",
    ..CIPHER
};

const WEAK_KEY_RANDOM: Rule = Rule {
    id: "csharp-weak-randomness-for-cryptographic-key",
    category: "security",
    subcategories: &["crypto.weak"],
    title: "System.Random supplies bytes for a cryptographic key",
    message: "Generate cryptographic key material with RandomNumberGenerator instead of System.Random.",
    reference: "https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.randomnumbergenerator",
};

pub(in crate::analyzers::framework_checks) const RULES: [&Rule; 4] =
    [&CIPHER, &KEY_EXCHANGE, &ECB, &WEAK_KEY_RANDOM];

const CRYPTO_NAMESPACE: &str = "System.Security.Cryptography";
const SYSTEM_NAMESPACE: &str = "System";
const FORMATTER: &str = "RSAPKCS1KeyExchangeFormatter";
const SYMMETRIC: &[&str] = &[
    "Aes",
    "DES",
    "RC2",
    "Rijndael",
    "SymmetricAlgorithm",
    "TripleDES",
];

pub(super) fn inspect(
    workspace: &Path,
    path: &str,
    source: &str,
    tree: Node<'_>,
) -> Vec<AgentFinding> {
    if !source.contains("DES")
        && !source.contains("RC2")
        && !source.contains("CreateKeyExchange")
        && !source.contains("EncryptEcb")
        && !source.contains("NextBytes")
    {
        return Vec::new();
    }
    let names = Names::in_directory(CRYPTO_NAMESPACE, workspace, Path::new(path), tree, source);
    let mut findings: Vec<_> = descendants(tree)
        .filter(|node| node.kind() == "invocation_expression")
        .filter_map(|call| {
            let (rule, evidence) = evidence(call, source, &names)?;
            Some(rule.finding(
                location(path, call, source),
                vec![location(path, evidence, source)],
            ))
        })
        .collect();
    if source.contains("NextBytes") {
        let system =
            Names::in_directory(SYSTEM_NAMESPACE, workspace, Path::new(path), tree, source);
        findings.extend(weak_key_randomness(path, source, tree, &names, &system));
    }
    findings
}

fn weak_key_randomness(
    path: &str,
    source: &str,
    tree: Node<'_>,
    crypto: &Names,
    system: &Names,
) -> Vec<AgentFinding> {
    descendants(tree)
        .filter(|call| call.kind() == "invocation_expression")
        .filter_map(|call| {
            let function = call.child_by_field_name("function")?;
            let receiver = member_owner(function, "NextBytes", source)?;
            if arg_count(call)? != 1 {
                return None;
            }
            let arguments = call.child_by_field_name("arguments")?;
            let key = children(arguments)
                .find(|node| node.kind() == "argument")
                .and_then(|argument| children(argument).find(|node| !is_trivia(node)))?;
            if key.kind() != "identifier" {
                return None;
            }
            let method = enclosing_method(call)?;
            let rng = local_receiver(receiver, source)?;
            if enclosing_method(receiver) != Some(method)
                || !stable_receiver(rng, receiver, source)
                || !is_system_random(rng, source, system)
            {
                return None;
            }
            let key_binding = local_receiver(key, source)?;
            if enclosing_method(key) != Some(method)
                || !is_byte_array(key_binding, source)
            {
                return None;
            }
            let sink = descendants(method)
                .filter(|node| node.start_byte() > call.start_byte())
                .filter(|node| enclosing_method(*node) == Some(method))
                .find(|node| is_key_sink(*node, key_binding, source, crypto))?;
            if enclosing_block(call) != enclosing_block(sink)
                || !compatible_control_path(call, sink, method)
                || key_is_changed(method, key_binding, call, sink, source)
            {
                return None;
            }
            Some(WEAK_KEY_RANDOM.finding(
                location(path, sink, source),
                vec![location(path, call, source), location(path, key, source)],
            ))
        })
        .collect()
}

fn is_system_random(binding: Node<'_>, source: &str, system: &Names) -> bool {
    if binding.kind() != "variable_declarator" {
        return false;
    }
    let initializer = binding_initializer(binding);
    let Some(initializer) = initializer else {
        return false;
    };
    let Some(ty) = initializer.child_by_field_name("type") else {
        return false;
    };
    system.resolves(ty, source, &["Random"], false)
}

fn is_byte_array(binding: Node<'_>, source: &str) -> bool {
    binding_type(binding).is_some_and(|ty| {
        ty.kind() == "array_type"
            && children(ty)
                .any(|part| part.kind() == "predefined_type" && text(part, source) == "byte")
    })
}

fn key_is_changed(
    method: Node<'_>,
    binding: Node<'_>,
    source_call: Node<'_>,
    sink: Node<'_>,
    source: &str,
) -> bool {
    descendants(method).any(|node| {
        node.start_byte() > source_call.start_byte()
            && node.start_byte() < sink.start_byte()
            && (node.kind() == "assignment_expression"
                && node.child_by_field_name("left").is_some_and(|left| {
                    let left = strip_parens(left);
                    match left.kind() {
                        "identifier" => local_receiver(left, source) == Some(binding),
                        "element_access_expression" => left
                            .child_by_field_name("expression")
                            .is_some_and(|base| local_receiver(base, source) == Some(binding)),
                        _ => false,
                    }
                })
                || node.kind() == "invocation_expression"
                    && member_owner(
                        node.child_by_field_name("function").unwrap_or(node),
                        "GetBytes",
                        source,
                    )
                    .is_some_and(|_| {
                        node.child_by_field_name("arguments").is_some_and(|arguments| {
                            children(arguments).any(|argument| {
                                children(argument)
                                    .find(|child| !is_trivia(child))
                                    .is_some_and(|value| {
                                        local_receiver(value, source) == Some(binding)
                                    })
                            })
                        })
                    }))
    })
}

fn is_key_sink(node: Node<'_>, key_binding: Node<'_>, source: &str, crypto: &Names) -> bool {
    if node.kind() == "assignment_expression" {
        let Some(left) = node.child_by_field_name("left") else {
            return false;
        };
        let Some(owner) = member_owner(left, "Key", source) else {
            return false;
        };
        let Some(value) = node.child_by_field_name("right") else {
            return false;
        };
        if value.kind() != "identifier" || local_receiver(value, source) != Some(key_binding) {
            return false;
        }
        let Some(binding) = local_receiver(owner, source) else {
            return false;
        };
        return binding_type(binding)
            .is_some_and(|ty| crypto.resolves(ty, source, SYMMETRIC, false));
    }
    if node.kind() != "object_creation_expression" {
        return false;
    }
    if crypto
        .new_type(node, source, &["AesGcm", "AesCcm", "ChaCha20Poly1305"])
        .is_none()
    {
        return false;
    }
    let Some(arguments) = node.child_by_field_name("arguments") else {
        return false;
    };
    children(arguments)
        .find(|argument| argument.kind() == "argument")
        .and_then(|argument| children(argument).find(|child| !is_trivia(child)))
        .is_some_and(|value| {
            value.kind() == "identifier" && local_receiver(value, source) == Some(key_binding)
        })
}

fn enclosing_block(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(parent) = node.parent() {
        if parent.kind() == "block" {
            return Some(parent);
        }
        node = parent;
    }
    None
}

fn compatible_control_path(source_call: Node<'_>, sink: Node<'_>, method: Node<'_>) -> bool {
    fn path<'tree>(
        mut node: Node<'tree>,
        method: Node<'tree>,
    ) -> Option<Vec<(Node<'tree>, Node<'tree>)>> {
        let mut path = Vec::new();
        while let Some(parent) = node.parent() {
            if matches!(
                parent.kind(),
                "if_statement"
                    | "switch_statement"
                    | "switch_expression"
                    | "conditional_expression"
                    | "while_statement"
                    | "do_statement"
                    | "for_statement"
                    | "foreach_statement"
                    | "for_each_statement"
                    | "try_statement"
                    | "catch_clause"
                    | "finally_clause"
                    | "using_statement"
                    | "lock_statement"
            ) {
                path.push((parent, node));
            }
            if parent == method {
                path.reverse();
                return Some(path);
            }
            node = parent;
        }
        None
    }
    path(source_call, method) == path(sink, method)
}

fn evidence<'tree>(
    call: Node<'tree>,
    source: &str,
    names: &Names,
) -> Option<(&'static Rule, Node<'tree>)> {
    let function = call.child_by_field_name("function")?;
    if let Some(owner) = factory(call, source, names, &["DES", "RC2"]) {
        return Some((&CIPHER, owner));
    }
    if let Some(receiver) = member_owner(function, "CreateKeyExchange", source) {
        if !(1..=2).contains(&arg_count(call)?) {
            return None;
        }
        let receiver = strip_parens(receiver);
        let creation = if receiver.kind() == "object_creation_expression" {
            receiver
        } else {
            let binding = local_receiver(receiver, source)?;
            if !stable_receiver(binding, receiver, source) {
                return None;
            }
            binding_initializer(binding)?
        };
        if arg_count(creation)? != 1 {
            return None;
        }
        return names
            .new_type(creation, source, &[FORMATTER])
            .map(|ty| (&KEY_EXCHANGE, ty));
    }
    let receiver = strip_parens(member_owner(function, "EncryptEcb", source)?);
    if !(2..=3).contains(&arg_count(call)?) {
        return None;
    }
    if let Some(owner) = factory(receiver, source, names, SYMMETRIC) {
        return Some((&ECB, owner));
    }
    let binding = local_receiver(receiver, source)?;
    let ty = binding_type(binding)?;
    if names.resolves(ty, source, SYMMETRIC, false) {
        Some((&ECB, ty))
    } else if ty.kind() == "implicit_type" {
        factory(binding_initializer(binding)?, source, names, SYMMETRIC).map(|owner| (&ECB, owner))
    } else {
        None
    }
}

fn arg_count(call: Node<'_>) -> Option<usize> {
    Some(
        children(call.child_by_field_name("arguments")?)
            .filter(|arg| arg.kind() == "argument")
            .count(),
    )
}

fn factory<'tree>(
    call: Node<'tree>,
    source: &str,
    names: &Names,
    allowed: &[&str],
) -> Option<Node<'tree>> {
    if call.kind() != "invocation_expression" || arg_count(call)? != 0 {
        return None;
    }
    let owner = member_owner(call.child_by_field_name("function")?, "Create", source)?;
    names
        .resolves(owner, source, allowed, true)
        .then_some(owner)
}

fn stable_receiver(binding: Node<'_>, receiver: Node<'_>, source: &str) -> bool {
    let receiver_name = identifier(receiver, source);
    let Some(method) = enclosing_method(receiver) else {
        return false;
    };
    !descendants(method).any(|node| {
        if node.start_byte() <= binding.start_byte() {
            return false;
        }
        let target = match node.kind() {
            "assignment_expression" => expression_field(node, "left"),
            "ref_expression" | "makeref_expression" => {
                children(node).find(|child| !is_trivia(child))
            }
            "argument"
                if node
                    .children(&mut node.walk())
                    .any(|token| matches!(token.kind(), "ref" | "out")) =>
            {
                children(node).last().map(strip_parens)
            }
            _ => None,
        };
        target.is_some_and(|target| {
            matches!(target.kind(), "identifier" | "tuple_expression")
                && descendants(target).any(|part| {
                    part.kind() == "identifier" && identifier(part, source) == receiver_name
                })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    fn check(source: &str) -> Vec<String> {
        let workspace = tempfile::tempdir().unwrap();
        let syntax = parser_for(Language::CSharp)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!syntax.root_node().has_error());
        inspect(workspace.path(), "Crypto.cs", source, syntax.root_node())
            .into_iter()
            .filter_map(|finding| finding.source.rule_id)
            .collect()
    }

    #[test]
    fn proves_resolved_framework_ciphers_and_receiver_types() {
        let source = r#"using System.Security.Cryptography;
class Example {
    void Encrypt(byte[] bytes, SymmetricAlgorithm algorithm, RSA key) {
        using var des = DES.Create();
        using var aes = global::System.Security.Cryptography.Aes.Create();
        aes.EncryptEcb(bytes, PaddingMode.None);
        algorithm.EncryptEcb(bytes, PaddingMode.None);
        var formatter = new RSAPKCS1KeyExchangeFormatter(key);
        formatter.CreateKeyExchange(bytes);
    }
}"#;
        assert_eq!(check(source), [CIPHER.id, ECB.id, ECB.id, KEY_EXCHANGE.id]);
    }

    #[test]
    fn abstains_for_replaced_formatters_and_shadowed_crypto_names() {
        let source = r#"using System.Security.Cryptography;
class DES { public static DES Create() => new DES(); }
class Example {
    void Encrypt(byte[] bytes, RSA key) {
        DES.Create();
        var formatter = new RSAPKCS1KeyExchangeFormatter(key);
        Replace(ref formatter);
        formatter.CreateKeyExchange(bytes);
        var aes = Aes.Create();
        aes.DecryptEcb(bytes, PaddingMode.None);
    }
    static void Replace(ref RSAPKCS1KeyExchangeFormatter formatter) { }
}"#;
        assert!(check(source).is_empty());
    }

    #[test]
    fn abstains_for_deconstructed_receivers_and_relative_namespace_shadows() {
        let reassignment = r#"using System.Security.Cryptography;
class Example {
    void Encrypt(byte[] bytes, RSA key, RSAPKCS1KeyExchangeFormatter replacement) {
        var formatter = new RSAPKCS1KeyExchangeFormatter(key);
        (formatter, _) = (replacement, 0);
        formatter.CreateKeyExchange(bytes);
        var another = new RSAPKCS1KeyExchangeFormatter(key);
        ref var alias = ref another;
        alias = replacement;
        another.CreateKeyExchange(bytes);
    }
}"#;
        let shadow = r#"namespace App {
    namespace System.Security.Cryptography {
        class DES { public static DES Create() => new DES(); }
    }
    class Example {
        void Encrypt() => System.Security.Cryptography.DES.Create();
    }
}"#;
        assert!(check(reassignment).is_empty());
        assert!(check(shadow).is_empty());
    }

    #[test]
    fn reports_random_bytes_only_when_the_same_buffer_reaches_crypto_key_sinks() {
        let source = r#"using System;
using System.Security.Cryptography;
class Example {
    void Generate() {
        var rng = new System.Random();
        byte[] key = new byte[16];
        rng.NextBytes(key);
        SymmetricAlgorithm cipher = Aes.Create();
        cipher.Key = key;

        var rng2 = new System.Random();
        byte[] key2 = new byte[16];
        rng2.NextBytes(key2);
        var gcm = new AesGcm(key2);

        var rng3 = new System.Random();
        byte[] key3 = new byte[16];
        rng3.NextBytes(key3);
        var ccm = new AesCcm(key3);

        var rng4 = new System.Random();
        byte[] key4 = new byte[16];
        rng4.NextBytes(key4);
        var chacha = new ChaCha20Poly1305(key4);

        var secure = RandomNumberGenerator.Create();
        byte[] secureKey = new byte[16];
        secure.GetBytes(secureKey);
        var safe = new AesGcm(secureKey);

        var unused = new System.Random();
        byte[] nonKey = new byte[16];
        unused.NextBytes(nonKey);
        Console.WriteLine(nonKey.Length);

        var unrelated = new Other();
        unrelated.Key = key;
    }
}
class Other { public byte[] Key { get; set; } }
"#;
        let findings = check(source);
        let weak: Vec<_> = findings
            .into_iter()
            .filter(|finding| *finding == WEAK_KEY_RANDOM.id)
            .collect();
        assert_eq!(weak.len(), 4);
    }
}
