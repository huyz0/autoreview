use tree_sitter::Node;

use super::{integer_literal, mark_weak_algorithm};
use crate::analyzers::framework_checks::python::arguments::{argument_at, static_value, Argument};
use crate::analyzers::framework_checks::python::bindings::Target;
use crate::analyzers::framework_checks::python::{
    calls, location, text, unparenthesized, AgentFinding, PythonBindings, Rule,
};

pub(in crate::analyzers::framework_checks::python) const LEGACY_ENCRYPTION: Rule = Rule {
    id: "python-legacy-cipher-encryption",
    category: "security",
    subcategories: &["crypto.algorithm"],
    title: "Python encrypts with a legacy cipher",
    message: "Use a modern authenticated cipher for new data. Keep legacy decryption isolated for compatibility.",
    reference: "https://cryptography.io/en/stable/hazmat/decrepit/ciphers/",
};

pub(in crate::analyzers::framework_checks::python) const ECB_ENCRYPTION: Rule = Rule {
    id: "python-ecb-encryption",
    title: "Python encrypts in ECB mode",
    message: "ECB exposes patterns in the plaintext. Use an authenticated mode such as GCM or use a high-level authenticated encryption API.",
    reference: "https://www.pycryptodome.org/src/cipher/classic#ecb-mode",
    ..LEGACY_ENCRYPTION
};

struct Selection<'tree> {
    rule: &'static Rule,
    name: &'static str,
    value: Node<'tree>,
    aliases: Vec<Node<'tree>>,
}

pub(in crate::analyzers::framework_checks::python) fn inspect_encryption<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(callee) = call.child_by_field_name("function").map(unparenthesized) else {
        return;
    };
    let Some((method, receiver)) = callee
        .child_by_field_name("attribute")
        .zip(callee.child_by_field_name("object"))
    else {
        return;
    };
    let method = text(method, file.source);
    if !matches!(method, "encryptor" | "encrypt") {
        return;
    }
    let (setup, aliases) = static_value(&file.bindings, receiver);
    let Some(factory) = constructor(file, setup) else {
        return;
    };
    let selections = match method {
        "encryptor"
            if matches!(
                factory.name.as_str(),
                "cryptography.hazmat.primitives.ciphers.Cipher"
                    | "cryptography.hazmat.primitives.ciphers.base.Cipher"
            ) =>
        {
            cryptography_selections(file, setup)
        }
        "encrypt" if pycryptodome_cipher(&factory.name).is_some() => {
            pycryptodome_selections(file, setup, &factory.name)
        }
        _ => return,
    };
    for selection in selections.into_iter().flatten() {
        let related = std::iter::once(selection.value)
            .chain((selection.value != setup).then_some(setup))
            .chain(selection.aliases)
            .chain(aliases.iter().copied())
            .chain(factory.import)
            .map(|node| {
                let mut evidence = location(file.path, node, file.source);
                evidence.snippet = format!("Evidence for the {} cipher selection", selection.name);
                evidence
            })
            .collect();
        let mut anchor = location(file.path, call, file.source);
        anchor.snippet = format!("Encryption uses {}", selection.name);
        let mut finding = selection.rule.finding(anchor, related);
        if selection.rule.id == LEGACY_ENCRYPTION.id {
            finding.message = format!(
                "This operation selects {}. {}",
                selection.name, finding.message
            );
        }
        mark_weak_algorithm(&mut finding);
        findings.push(finding);
    }
}

fn constructor<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<Target<'tree>> {
    if call.kind() != "call" {
        return None;
    }
    let target = file
        .bindings
        .resolve_aliases(call.child_by_field_name("function")?)?;
    (target.import.is_some() && !calls::local_module(file.project, file.path, &target.name))
        .then_some(target)
}

fn cryptography_selections<'tree>(
    file: &PythonBindings<'_, 'tree>,
    setup: Node<'tree>,
) -> [Option<Selection<'tree>>; 2] {
    let algorithm = (|| {
        let Argument::Value(algorithm) = argument_at(setup, 0, "algorithm", file.source)? else {
            return None;
        };
        let (value, aliases) = static_value(&file.bindings, algorithm);
        let target = constructor(file, value)?;
        let name = target
            .name
            .strip_prefix("cryptography.hazmat.primitives.ciphers.algorithms.")
            .or_else(|| {
                target
                    .name
                    .strip_prefix("cryptography.hazmat.decrepit.ciphers.algorithms.")
            })?;
        if !matches!(
            name,
            "ARC4" | "Blowfish" | "CAST5" | "IDEA" | "RC2" | "SEED" | "TripleDES"
        ) {
            return None;
        }
        let name = legacy_cipher(name)?;
        Some(Selection {
            rule: &LEGACY_ENCRYPTION,
            name,
            value,
            aliases,
        })
    })();
    let ecb = (|| {
        let Argument::Value(mode) = argument_at(setup, 1, "mode", file.source)? else {
            return None;
        };
        let (value, aliases) = static_value(&file.bindings, mode);
        let target = constructor(file, value)?;
        matches!(
            target.name.as_str(),
            "cryptography.hazmat.primitives.ciphers.modes.ECB"
                | "cryptography.hazmat.decrepit.ciphers.modes.ECB"
        )
        .then_some(Selection {
            rule: &ECB_ENCRYPTION,
            name: "ECB",
            value,
            aliases,
        })
    })();
    [algorithm, ecb]
}

fn pycryptodome_selections<'tree>(
    file: &PythonBindings<'_, 'tree>,
    setup: Node<'tree>,
    factory: &str,
) -> [Option<Selection<'tree>>; 2] {
    let Some(cipher) = pycryptodome_cipher(factory) else {
        return [None, None];
    };
    let legacy = matches!(
        cipher,
        "ARC2" | "ARC4" | "Blowfish" | "CAST" | "DES" | "DES3"
    );
    let algorithm = legacy
        .then(|| legacy_cipher(cipher))
        .flatten()
        .map(|name| Selection {
            rule: &LEGACY_ENCRYPTION,
            name,
            value: setup,
            aliases: Vec::new(),
        });
    let mode = (|| {
        if !matches!(
            cipher,
            "AES" | "ARC2" | "Blowfish" | "CAST" | "DES" | "DES3"
        ) {
            return None;
        }
        let Argument::Value(mode) = argument_at(setup, 1, "mode", file.source)? else {
            return None;
        };
        let (value, aliases) = static_value(&file.bindings, mode);
        let mode_constant = file
            .bindings
            .resolve_aliases(value)
            .is_some_and(|resolved| {
                resolved.import.is_some()
                    && !calls::local_module(file.project, file.path, &resolved.name)
                    && resolved
                        .name
                        .strip_suffix(".MODE_ECB")
                        .is_some_and(|prefix| factory.strip_suffix(".new") == Some(prefix))
            });
        (mode_constant || integer_literal(value, file.source) == Some(1)).then_some(Selection {
            rule: &ECB_ENCRYPTION,
            name: "ECB",
            value,
            aliases,
        })
    })();
    [algorithm, mode]
}

fn pycryptodome_cipher(factory: &str) -> Option<&str> {
    factory
        .strip_prefix("Crypto.Cipher.")
        .or_else(|| factory.strip_prefix("Cryptodome.Cipher."))?
        .strip_suffix(".new")
}

fn legacy_cipher(name: &str) -> Option<&'static str> {
    match name {
        "ARC2" | "RC2" => Some("RC2"),
        "ARC4" => Some("RC4"),
        "Blowfish" => Some("Blowfish"),
        "CAST" | "CAST5" => Some("CAST5"),
        "DES" => Some("DES"),
        "DES3" | "TripleDES" => Some("Triple DES"),
        "IDEA" => Some("IDEA"),
        "SEED" => Some("SEED"),
        _ => None,
    }
}
