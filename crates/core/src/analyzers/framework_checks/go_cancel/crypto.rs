use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    super::{children, descendants, location, text, Rule},
    package::{declaration_names, import_alias, local_names, package_alias, unsigned_integer, File},
    package_calls::selector,
};

pub(in crate::analyzers::framework_checks) const RSA_RULE: Rule = Rule {
    id: "go-rsa-undersized-key",
    category: "security",
    subcategories: &["crypto.algorithm"],
    title: "Go RSA key generation requests fewer than 2048 bits",
    message: "Generate RSA keys with at least 2048 bits if the protocol requires RSA.",
    reference: "https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html#algorithms",
};

pub(in crate::analyzers::framework_checks) const DES_RULE: Rule = Rule {
    id: "go-des-cipher",
    category: "security",
    subcategories: &["crypto.algorithm"],
    title: "Go code constructs a DES or Triple DES cipher",
    message: "Use an authenticated modern cipher for new encryption. Isolate legacy DES or Triple DES decryption used for migration.",
    reference: "https://pkg.go.dev/crypto/des",
};

pub(in crate::analyzers::framework_checks) const RC4_RULE: Rule = Rule {
    id: "go-rc4-cipher",
    category: "security",
    subcategories: &["crypto.algorithm"],
    title: "Go code constructs an RC4 cipher",
    message: "Replace RC4 for new encryption with an authenticated modern cipher. Isolate any legacy decryption needed for migration.",
    reference: "https://pkg.go.dev/crypto/rc4",
};

pub(in crate::analyzers::framework_checks) const HASH_RULE: Rule = Rule {
    id: "go-weak-hash",
    category: "security",
    subcategories: &["crypto.algorithm"],
    title: "Go code uses MD5 or SHA-1",
    message: "MD5 and SHA-1 are unsuitable for collision-resistant hashing. Use a digest or authentication scheme appropriate to the purpose.",
    reference: "https://cwe.mitre.org/data/definitions/327.html",
};

#[derive(Clone, Copy)]
enum Package {
    Rsa,
    Des,
    Rc4,
    Hash,
}

const PACKAGES: [(&str, &str, Package); 5] = [
    ("crypto/rsa", "rsa", Package::Rsa),
    ("crypto/des", "des", Package::Des),
    ("crypto/rc4", "rc4", Package::Rc4),
    ("crypto/md5", "md5", Package::Hash),
    ("crypto/sha1", "sha1", Package::Hash),
];

pub(in crate::analyzers::framework_checks) fn digest_224_sites<'tree>(
    root: Node<'tree>,
    source: &str,
) -> Vec<Node<'tree>> {
    let imports = [
        ("crypto/sha256", "sha256"),
        ("crypto/sha3", "sha3"),
        ("golang.org/x/crypto/sha3", "sha3"),
    ]
    .into_iter()
    .filter_map(|(module, name)| import_alias(root, source, module, name))
    .collect::<Vec<_>>();
    if imports.is_empty() {
        return Vec::new();
    }
    children(root)
        .filter(|item| {
            matches!(
                item.kind(),
                "function_declaration" | "method_declaration" | "var_declaration"
            )
        })
        .flat_map(|item| {
            let mut locals = local_names(item, source);
            locals.extend(declaration_names(item).into_iter().map(|name| text(name, source)));
            let imports = &imports;
            descendants(item).filter_map(move |call| {
                if call.kind() != "call_expression" || call.has_error() {
                    return None;
                }
                let (owner, member) = selector(call.child_by_field_name("function")?, source)?;
                if !imports.contains(&owner) || locals.contains(owner) {
                    return None;
                }
                let arity = children(call.child_by_field_name("arguments")?)
                    .filter(|node| !node.is_extra())
                    .count();
                matches!((member, arity), ("New224", 0) | ("Sum224", 1)).then_some(call)
            })
        })
        .collect()
}

pub(super) fn findings(file: &File) -> Vec<AgentFinding> {
    let source = &file.source;
    let imports: Vec<_> = PACKAGES
        .into_iter()
        .filter_map(|(path, name, package)| {
            if !source.contains(path) {
                return None;
            }
            Some((package_alias(file, path, name)?, package))
        })
        .collect();
    if imports.is_empty() {
        return Vec::new();
    }

    children(file.root()).flat_map(|owner| {
        let locals = local_names(owner, source);
        let imports = &imports;
        descendants(owner).filter_map(move |call| {
            if call.kind() != "call_expression" { return None; }
            let callee = call.child_by_field_name("function").filter(|node| node.kind() == "selector_expression")?;
            let receiver = callee.child_by_field_name("operand").filter(|node| node.kind() == "identifier")?;
            let alias = text(receiver, source);
            let package = imports.iter().find(|(name, _)| *name == alias && !locals.contains(*name))?.1;
            let member = text(callee.child_by_field_name("field")?, source);
            let mut related = Vec::new();
            let (rule, anchor, cwe, detail) = match (package, member) {
                (Package::Rsa, "GenerateKey" | "GenerateMultiPrimeKey") => {
                    let args = call.child_by_field_name("arguments")?;
                    let mut args = children(args).filter(|node| node.kind() != "comment").rev();
                    let size = args.next()?;
                    if args.count() != if member == "GenerateKey" { 1 } else { 2 } { return None; }
                    let bits = unsigned_integer(size, source).or_else(|| {
                        let name = text(size, source);
                        if size.kind() != "identifier" || locals.contains(name) { return None; }
                        let value = file_constant(file.root(), name, source)?;
                        let bits = unsigned_integer(value, source)?;
                        related.push(location(&file.path, value, source));
                        Some(bits)
                    })?;
                    if bits >= 2048 { return None; }
                    related.push(location(&file.path, call, source));
                    let detail = format!("This call requests a {bits}-bit RSA key. Use at least 2048 bits if the protocol requires RSA.");
                    (&RSA_RULE, size, "CWE-326", Some(detail))
                }
                (Package::Des, "NewCipher" | "NewTripleDESCipher") => (&DES_RULE, call, "CWE-327", None),
                (Package::Rc4, "NewCipher") => (&RC4_RULE, call, "CWE-327", None),
                (Package::Hash, "New" | "Sum") => (&HASH_RULE, call, "CWE-327", None),
                _ => return None,
            };
            let mut finding = rule.finding(location(&file.path, anchor, source), related);
            if let Some(detail) = detail { finding.message = detail; }
            if let Some(meta) = &mut finding.meta {
                meta.insert("cwe".into(), serde_json::json!([cwe]));
                if matches!(package, Package::Hash) {
                    meta.insert("owasp".into(), serde_json::json!(["A02:2021"]));
                    meta.insert("confidence".into(), serde_json::json!("HIGH"));
                }
            }
            Some(finding)
        })
    }).collect()
}

fn file_constant<'t>(root: Node<'t>, name: &str, source: &str) -> Option<Node<'t>> {
    let spec = children(root)
        .filter(|node| node.kind() == "const_declaration")
        .flat_map(children)
        .find(|spec| {
            if spec.kind() != "const_spec" {
                return false;
            }
            let mut cursor = spec.walk();
            let mut names = spec.children_by_field_name("name", &mut cursor);
            names.next().is_some_and(|node| text(node, source) == name) && names.next().is_none()
        })?;
    let mut values =
        children(spec.child_by_field_name("value")?).filter(|node| node.kind() != "comment");
    let value = values.next()?;
    values.next().is_none().then_some(value)
}
