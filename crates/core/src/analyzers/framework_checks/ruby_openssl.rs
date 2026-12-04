use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    children, descendants, location,
    rails_config::defines_constant,
    ruby_syntax::{
        constant_path, import_applies, imports_library, literal_string, modifies_namespace,
        stable_value,
    },
    text, Rule,
};
use crate::analyzers::sensitive_excerpts::SensitiveExcerpts;

const RSA_SIZE: Rule = Rule {
    id: "ruby-openssl-rsa-weak-key-size",
    category: "security",
    subcategories: &["crypto.weak"],
    title: "Ruby OpenSSL requests an RSA key smaller than 2,048 bits",
    message:
        "Generate RSA keys with at least 2,048 bits and rotate smaller keys that are still in use.",
    reference: "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final",
};

const PASSPHRASE: Rule = Rule {
    id: "ruby-openssl-rsa-literal-passphrase",
    subcategories: &["secrets.hardcoded-credentials"],
    title: "Ruby OpenSSL is passed an RSA key passphrase stored in source",
    message: "Read the passphrase from managed secrets or protected runtime input. Rotate any passphrase that was committed.",
    reference: "https://docs.ruby-lang.org/en/master/OpenSSL/PKey/RSA.html",
    ..RSA_SIZE
};

const WEAK_SIGNATURE_DIGEST: Rule = Rule {
    id: "ruby-openssl-signs-with-weak-digest",
    category: "security",
    subcategories: &["crypto.weak"],
    title: "Ruby OpenSSL signs with a collision-prone digest",
    message: "Use a supported collision-resistant digest for new signatures.",
    reference: "https://csrc.nist.gov/projects/hash-functions/nist-policy-on-hash-functions",
};

pub(super) const RULES: [&Rule; 3] = [&RSA_SIZE, &PASSPHRASE, &WEAK_SIGNATURE_DIGEST];
const RSA: &[&str] = &["OpenSSL", "PKey", "RSA"];

pub(super) fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    sensitive: &mut SensitiveExcerpts,
) -> Vec<AgentFinding> {
    if !source.contains("OpenSSL")
        || !source.contains("openssl")
        || modifies_namespace(root, source, "OpenSSL")
    {
        return Vec::new();
    }
    let imports: Vec<_> = descendants(root)
        .filter(|node| imports_library(*node, source, "openssl"))
        .collect();
    if imports.is_empty() {
        return Vec::new();
    }
    let file_shadowed = defines_constant(root, source, "File");
    let mut findings = Vec::new();
    for site in descendants(root).filter(|node| node.kind() == "call") {
        let Some((receiver, name, args)) = invocation(site, source) else {
            continue;
        };
        if !matches!(name, "new" | "generate" | "export" | "to_pem" | "sign")
            || !imports.iter().any(|import| import_applies(*import, site))
        {
            continue;
        }
        if name == "sign" {
            if let Some(digest) = signing_digest(receiver, &args, site, source, &imports) {
                let mut anchor = location(path, site, source);
                anchor.snippet = "OpenSSL signing operation with a weak digest".into();
                let mut related = location(path, digest, source);
                related.snippet = "Signature digest selected here".into();
                findings.push(WEAK_SIGNATURE_DIGEST.finding(anchor, vec![related]));
            }
            continue;
        }
        if let Some(bits) = rsa_bits(receiver, name, &args, source, site) {
            if decimal(bits, source).is_some_and(|size| (1..2048).contains(&size)) {
                findings.push(RSA_SIZE.finding(
                    location(path, site, source),
                    vec![location(path, bits, source)],
                ));
            }
        }
        let [input, credential] = args.as_slice() else {
            continue;
        };
        let imports_key = name == "new"
            && constant_path(receiver, RSA, source)
            && !file_shadowed
            && file_read(stable_value(*input, site, source), source);
        let exports_key = matches!(name, "export" | "to_pem") && {
            let generated = stable_value(receiver, site, source);
            imports
                .iter()
                .any(|import| import_applies(*import, generated))
                && generated_key(generated, source)
                && openssl_cipher(stable_value(*input, site, source), source)
        };
        if !imports_key && !exports_key {
            continue;
        }
        let passphrase = stable_value(*credential, site, source);
        if literal_string(passphrase, source).is_none() {
            continue;
        }
        let mut anchor = location(path, site, source);
        let mut evidence = location(path, passphrase, source);
        // Redact other rules' excerpts on the same source lines as well.
        sensitive.add(path, anchor.range);
        sensitive.add(path, evidence.range);
        anchor.snippet = "RSA key call with a literal passphrase".into();
        evidence.snippet = "Passphrase declaration".into();
        findings.push(PASSPHRASE.finding(anchor, vec![evidence]));
    }
    findings
}

fn signing_digest<'tree>(
    receiver: Node<'tree>,
    args: &[Node<'tree>],
    site: Node<'tree>,
    source: &str,
    imports: &[Node<'tree>],
) -> Option<Node<'tree>> {
    let [first, second] = args else {
        return None;
    };
    let constructor = stable_value(receiver, site, source);
    let (owner, method, arguments) = invocation(constructor, source)?;
    if !imports
        .iter()
        .any(|import| import_applies(*import, constructor))
    {
        return None;
    }
    let digest = if constant_path(owner, RSA, source)
        && matches!(method, "new" | "generate")
        && (1..=2).contains(&arguments.len())
    {
        *first
    } else if method == "new"
        && arguments.len() == 1
        && (constant_path(owner, &["OpenSSL", "X509", "Certificate"], source)
            || constant_path(owner, &["OpenSSL", "X509", "Request"], source))
    {
        *second
    } else {
        return None;
    };
    let digest = stable_value(digest, site, source);
    if weak_digest_name(digest, source) {
        return Some(digest);
    }
    let (owner, "new", args) = invocation(digest, source)? else {
        return None;
    };
    if !imports.iter().any(|import| import_applies(*import, digest)) {
        return None;
    }
    if constant_path(owner, &["OpenSSL", "Digest"], source) {
        let [algorithm] = args.as_slice() else {
            return None;
        };
        return weak_digest_name(*algorithm, source).then_some(*algorithm);
    }
    (args.is_empty()
        && ["MD5", "SHA1"]
            .iter()
            .any(|algorithm| constant_path(owner, &["OpenSSL", "Digest", algorithm], source)))
    .then_some(digest)
}

fn weak_digest_name(node: Node<'_>, source: &str) -> bool {
    literal_string(node, source)
        .is_some_and(|name| name.eq_ignore_ascii_case("SHA1") || name.eq_ignore_ascii_case("MD5"))
}

fn rsa_bits<'tree>(
    receiver: Node<'tree>,
    method: &str,
    args: &[Node<'tree>],
    source: &str,
    site: Node<'tree>,
) -> Option<Node<'tree>> {
    if !matches!(method, "new" | "generate") || !constant_path(receiver, RSA, source) {
        return None;
    }
    match args {
        [bits] => Some(stable_value(*bits, site, source)),
        [bits, exponent] if decimal(stable_value(*exponent, site, source), source).is_some() => {
            Some(stable_value(*bits, site, source))
        }
        _ => None,
    }
}

fn generated_key(node: Node<'_>, source: &str) -> bool {
    invocation(node, source).is_some_and(|(owner, method, args)| {
        rsa_bits(owner, method, &args, source, node)
            .and_then(|bits| decimal(bits, source))
            .is_some_and(|length| length > 0)
    })
}

fn file_read(node: Node<'_>, source: &str) -> bool {
    invocation(node, source).is_some_and(|(owner, method, args)| {
        matches!(method, "read" | "binread")
            && constant_path(owner, &["File"], source)
            && matches!(args.as_slice(), [path] if !matches!(
                path.kind(), "pair" | "splat_argument" | "hash_splat_argument" | "block_argument" | "forward_argument"
            ))
    })
}

fn openssl_cipher(node: Node<'_>, source: &str) -> bool {
    invocation(node, source).is_some_and(|(owner, method, args)| {
        method == "new"
            && constant_path(owner, &["OpenSSL", "Cipher"], source)
            && matches!(args.as_slice(), [name] if literal_string(*name, source).is_some())
    })
}

fn invocation<'tree, 'source>(
    node: Node<'tree>,
    source: &'source str,
) -> Option<(Node<'tree>, &'source str, Vec<Node<'tree>>)> {
    if node.kind() != "call" || node.child_by_field_name("block").is_some() {
        return None;
    }
    let receiver = node.child_by_field_name("receiver")?;
    let method = text(node.child_by_field_name("method")?, source);
    let arguments = node
        .child_by_field_name("arguments")
        .into_iter()
        .flat_map(children)
        .filter(|child| !child.is_extra())
        .collect();
    Some((receiver, method, arguments))
}

fn decimal(node: Node<'_>, source: &str) -> Option<u32> {
    let value = text(node, source);
    if node.kind() != "integer" || value.starts_with('0') && value.len() > 1 {
        return None;
    }
    let mut digits = value.bytes().filter(|byte| *byte != b'_');
    digits.try_fold(0u32, |value, digit| {
        if !digit.is_ascii_digit() {
            return None;
        }
        value.checked_mul(10)?.checked_add(u32::from(digit - b'0'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn distinguishes_literal_rsa_overloads_and_redacts_passphrases() {
        let source = r#"module Example
  require "openssl"
  def load
    size = 1024
    OpenSSL::PKey::RSA.new(size)
    OpenSSL::PKey::RSA.generate(2048)
    code = "fixture-canary-private"
    OpenSSL::PKey::RSA.new(File.read("fixture.pem"), code)
    key = OpenSSL::PKey::RSA.generate(2048)
    key.export(OpenSSL::Cipher.new("aes-256-cbc"), "fixture-canary-export")
    size = 2048
    OpenSSL::PKey::RSA.new(size)
    uncertain = "fixture-canary-unknown"
    observe(update(uncertain), OpenSSL::PKey::RSA.new(File.read("fixture.pem"), uncertain))
  end
end"#;
        let tree = parser_for(Language::Ruby)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let mut sensitive = SensitiveExcerpts::default();
        let mut hits = inspect("fixture.rb", source, tree.root_node(), &mut sensitive);
        let results: Vec<_> = hits
            .iter()
            .map(|hit| {
                (
                    hit.location.range.start_line,
                    hit.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            results,
            [(5, RSA_SIZE.id), (8, PASSPHRASE.id), (10, PASSPHRASE.id)]
        );
        sensitive.redact(&mut hits);
        for hit in hits {
            assert!(!hit.location.snippet.contains("fixture-canary"));
            assert!(hit
                .related_locations
                .iter()
                .flatten()
                .all(|location| !location.snippet.contains("fixture-canary")));
        }
    }
}
