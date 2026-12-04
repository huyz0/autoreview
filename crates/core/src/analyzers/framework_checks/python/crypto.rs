mod encryption;

use std::path::Path;

use tree_sitter::Node;

use super::arguments::{
    argument_at, integer_literal, literal_has_content, plain_string, static_value, Argument,
};
use super::bindings::Target;
use super::{descendants, location, AgentFinding, PythonBindings, Rule};
use crate::analyzers::framework_checks::digest_policy::is_224_algorithm;

pub(super) use encryption::{inspect_encryption, ECB_ENCRYPTION, LEGACY_ENCRYPTION};

pub(super) const AES_EMPTY_KEY: Rule = Rule {
    id: "python-aes-empty-key",
    category: "correctness",
    subcategories: &["cryptography.key-management"],
    title: "PyCryptodome AES receives an empty key",
    message: "Supply a valid AES key. An empty key is rejected by the AES constructor.",
    reference: "https://www.pycryptodome.org/src/cipher/aes",
};

pub(super) const WEAK_HASH: Rule = Rule {
    id: "python-weak-hash",
    category: "security",
    subcategories: &["crypto.algorithm"],
    title: "Python selects a digest with known collision weaknesses",
    message: "Use a collision-resistant digest for security decisions. For password storage, use a password hashing algorithm.",
    reference: "https://docs.python.org/3/library/hashlib.html",
};

pub(in crate::analyzers::framework_checks) fn digest_224_sites<'tree>(
    project: &Path,
    path: &str,
    root: Node<'tree>,
    source: &str,
) -> Vec<Node<'tree>> {
    let file = PythonBindings::new(root, source, project, path);
    descendants(root)
        .filter(|node| node.kind() == "call" && !node.has_error())
        .filter_map(|call| {
            let target = file.resolve(call.child_by_field_name("function")?)?;
            match target.as_str() {
                "hashlib.sha224" | "hashlib.sha3_224" => {}
                "hashlib.new" => {
                    let Argument::Value(name) = argument_at(call, 0, "name", source)? else {
                        return None;
                    };
                    let (value, _) = static_value(&file.bindings, name);
                    if !is_224_algorithm(plain_string(value, source)?) {
                        return None;
                    }
                }
                _ => return None,
            }
            if let Argument::Value(setting) = argument_at(call, usize::MAX, "usedforsecurity", source)? {
                if static_value(&file.bindings, setting).0.kind() == "false" {
                    return None;
                }
            }
            Some(call)
        })
        .collect()
}

pub(super) const RSA_SIZE: Rule = Rule {
    id: "python-cryptography-small-rsa-key",
    category: "security",
    subcategories: &["cryptography.key-management"],
    title: "Cryptography requests an RSA key below 2048 bits",
    message: "Generate an RSA key of at least 2048 bits. Increase the size if your application requires a higher security margin.",
    reference: "https://cryptography.io/en/stable/hazmat/primitives/asymmetric/rsa/",
};

pub(super) const PYCRYPTODOME_RSA_SIZE: Rule = Rule {
    id: "python-pycryptodome-small-rsa-key",
    title: "PyCryptodome requests an RSA key below its documented recommendation",
    message: "PyCryptodome recommends 3072 bits for a new RSA key. Use at least 3072 bits for new keys under that recommendation.",
    reference: "https://www.pycryptodome.org/src/public_key/rsa",
    ..RSA_SIZE
};

pub(super) const DSA_SIZE: Rule = Rule {
    id: "python-small-dsa-key",
    title: "Python requests a DSA key below 2048 bits",
    message: "If a legacy integration requires DSA, generate a key of at least 2048 bits. For new signatures, use a current algorithm such as EdDSA.",
    reference: "https://cryptography.io/en/stable/hazmat/primitives/asymmetric/dsa/",
    ..RSA_SIZE
};

pub(super) const EC_SIZE: Rule = Rule {
    id: "python-cryptography-small-ec-key",
    title: "Cryptography generates a key on a small elliptic curve",
    message: "Use a stronger supported curve such as SECP256R1 for new keys.",
    reference: "https://cryptography.io/en/stable/hazmat/primitives/asymmetric/ec/",
    ..RSA_SIZE
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    target: &Target<'tree>,
) -> Option<AgentFinding> {
    if matches!(
        target.name.as_str(),
        "Crypto.Cipher.AES.new" | "Cryptodome.Cipher.AES.new"
    ) {
        let Argument::Value(argument) = argument_at(call, 0, "key", file.source)? else {
            return None;
        };
        let (value, declarations) = static_value(&file.bindings, argument);
        return (literal_has_content(value, file.source) == Some(false)).then(|| {
            let related = declarations
                .into_iter()
                .chain(target.import)
                .map(|node| location(file.path, node, file.source))
                .collect();
            AES_EMPTY_KEY.finding(location(file.path, argument, file.source), related)
        });
    }
    if let Some((digest, argument, aliases)) = weak_digest(file, call, &target.name) {
        let mut anchor = location(file.path, call, file.source);
        anchor.snippet = format!("{digest} digest selected");
        let related = (argument != call)
            .then_some(argument)
            .into_iter()
            .chain(aliases)
            .chain(target.import)
            .map(|node| {
                let mut location = location(file.path, node, file.source);
                location.snippet = format!("Evidence for the {digest} algorithm");
                location
            })
            .collect();
        let mut finding = WEAK_HASH.finding(anchor, related);
        finding.message = format!(
            "{digest} has known collision weaknesses. {}",
            finding.message
        );
        mark_weak_algorithm(&mut finding);
        return Some(finding);
    }
    let (rule, slot, keyword, minimum) = match target.name.as_str() {
        "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key" => {
            (&RSA_SIZE, 1, "key_size", 2048)
        }
        "cryptography.hazmat.primitives.asymmetric.dsa.generate_private_key"
        | "cryptography.hazmat.primitives.asymmetric.dsa.generate_parameters" => {
            (&DSA_SIZE, 0, "key_size", 2048)
        }
        "cryptography.hazmat.primitives.asymmetric.ec.generate_private_key" => {
            (&EC_SIZE, 0, "curve", 0)
        }
        "Crypto.PublicKey.RSA.generate" | "Cryptodome.PublicKey.RSA.generate" => {
            (&PYCRYPTODOME_RSA_SIZE, 0, "bits", 3072)
        }
        "Crypto.PublicKey.DSA.generate" | "Cryptodome.PublicKey.DSA.generate" => {
            (&DSA_SIZE, 0, "bits", 2048)
        }
        _ => return None,
    };
    let Argument::Value(argument) = argument_at(call, slot, keyword, file.source)? else {
        return None;
    };
    let (value, declarations) = static_value(&file.bindings, argument);
    let weak = if rule.id == EC_SIZE.id {
        small_curve(file, value)
    } else {
        integer_literal(value, file.source).is_some_and(|size| size < minimum)
    };
    if !weak {
        return None;
    }
    let related = declarations
        .into_iter()
        .chain(target.import)
        .map(|node| location(file.path, node, file.source))
        .collect();
    let mut finding = rule.finding(location(file.path, argument, file.source), related);
    if let Some(meta) = &mut finding.meta {
        meta.insert("cwe".into(), serde_json::json!(["CWE-326"]));
    }
    Some(finding)
}

fn weak_digest<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    target: &str,
) -> Option<(&'static str, Node<'tree>, Vec<Node<'tree>>)> {
    if let Some(method) = target.strip_prefix("hashlib.") {
        let (name, anchor, aliases) = match method {
            "md5" | "sha1" => (method, call, Vec::new()),
            "new" => {
                let Argument::Value(name) = argument_at(call, 0, "name", file.source)? else {
                    return None;
                };
                let (value, aliases) = static_value(&file.bindings, name);
                (plain_string(value, file.source)?, name, aliases)
            }
            _ => return None,
        };
        let digest = weak_digest_name(name)?;
        if let Argument::Value(setting) =
            argument_at(call, usize::MAX, "usedforsecurity", file.source)?
        {
            if static_value(&file.bindings, setting).0.kind() == "false" {
                return None;
            }
        }
        return Some((digest, anchor, aliases));
    }
    let name = match target.strip_prefix("cryptography.hazmat.primitives.hashes.") {
        Some(name @ ("MD5" | "SHA1")) => name,
        _ => target
            .strip_prefix("Crypto.Hash.")
            .or_else(|| target.strip_prefix("Cryptodome.Hash."))?
            .strip_suffix(".new")?,
    };
    let digest = if name == "SHA" {
        "SHA-1"
    } else {
        weak_digest_name(name)?
    };
    Some((digest, call, Vec::new()))
}

fn weak_digest_name(name: &str) -> Option<&'static str> {
    [
        ("md2", "MD2"),
        ("md4", "MD4"),
        ("md5", "MD5"),
        ("sha1", "SHA-1"),
    ]
    .into_iter()
    .find(|(input, _)| name.eq_ignore_ascii_case(input))
    .map(|(_, display)| display)
}

fn mark_weak_algorithm(finding: &mut AgentFinding) {
    if let Some(meta) = &mut finding.meta {
        meta.insert("cwe".into(), serde_json::json!(["CWE-327"]));
    }
}

fn small_curve<'tree>(file: &PythonBindings<'_, 'tree>, value: Node<'tree>) -> bool {
    if value.kind() != "call" {
        return false;
    }
    let Some(name) = value
        .child_by_field_name("function")
        .and_then(|callee| file.bindings.resolve_aliases(callee))
        .map(|target| target.name)
    else {
        return false;
    };
    matches!(
        name.strip_prefix("cryptography.hazmat.primitives.asymmetric.ec."),
        Some("SECP192R1" | "SECT163K1" | "SECT163R2")
    )
}
