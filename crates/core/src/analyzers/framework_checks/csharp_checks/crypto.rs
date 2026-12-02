use std::collections::HashSet;
use std::path::Path;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    binding_in_scope, children, compact, descendants, enclosing_method, expression_field, location,
    member_owner, parser_for, read_snapshot_file, strip_parens, text, Language, Rule,
};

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

pub(in crate::analyzers::framework_checks) const RULES: [&Rule; 3] = [&CIPHER, &KEY_EXCHANGE, &ECB];

const CRYPTO_NAMESPACE: &str = "System.Security.Cryptography";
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
    {
        return Vec::new();
    }
    let mut names = Names::default();
    names.observe(tree, source, true);
    observe_siblings(workspace, Path::new(path), &mut names);
    descendants(tree)
        .filter(|node| node.kind() == "invocation_expression")
        .filter_map(|call| {
            let (rule, evidence) = evidence(call, source, &names)?;
            Some(rule.finding(
                location(path, call, source),
                vec![location(path, evidence, source)],
            ))
        })
        .collect()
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
            initializer(binding)?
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
    let declaration = if binding.kind() == "parameter" {
        binding
    } else {
        binding.parent()?
    };
    let ty = declaration.child_by_field_name("type")?;
    if names.resolves(ty, source, SYMMETRIC, false) {
        Some((&ECB, ty))
    } else if ty.kind() == "implicit_type" {
        factory(initializer(binding)?, source, names, SYMMETRIC).map(|owner| (&ECB, owner))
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

fn local_receiver<'tree>(receiver: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    if receiver.kind() != "identifier" {
        return None;
    }
    let method = enclosing_method(receiver)?;
    let name = identifier(receiver, source);
    let mut bindings = descendants(method).filter(|node| {
        matches!(node.kind(), "parameter" | "variable_declarator")
            && node.start_byte() < receiver.start_byte()
            && enclosing_method(*node) == Some(method)
            && binding_in_scope(*node, method, receiver)
            && node
                .child_by_field_name("name")
                .is_some_and(|id| identifier(id, source) == name)
    });
    let binding = bindings.next()?;
    bindings.next().is_none().then_some(binding)
}

fn initializer(binding: Node<'_>) -> Option<Node<'_>> {
    if binding.kind() != "variable_declarator" {
        return None;
    }
    let mut cursor = binding.walk();
    let mut values = binding
        .children(&mut cursor)
        .skip_while(|node| node.kind() != "=");
    values.next()?;
    values
        .find(|node| node.is_named() && !node.is_extra())
        .map(strip_parens)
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
                children(node).find(|child| !child.is_extra())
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

#[derive(Default)]
struct Names {
    types: HashSet<String>,
    values: HashSet<String>,
    crypto_types: HashSet<String>,
    imported: bool,
    unknown_static_import: bool,
}

impl Names {
    fn observe(&mut self, tree: Node<'_>, source: &str, current: bool) {
        for node in descendants(tree) {
            if node.kind() == "using_directive" {
                let directive = compact(node, source);
                if directive.starts_with("globalusing") || (current && node.parent() == Some(tree))
                {
                    self.imported |= matches!(
                        directive.as_str(),
                        "usingglobal::System.Security.Cryptography;"
                            | "globalusingglobal::System.Security.Cryptography;"
                            | "usingSystem.Security.Cryptography;"
                            | "globalusingSystem.Security.Cryptography;"
                    );
                    self.unknown_static_import |= directive.starts_with("usingstatic")
                        || directive.starts_with("globalusingstatic");
                }
                if current || directive.starts_with("globalusing") {
                    if let Some(name) = node.child_by_field_name("name") {
                        self.types.insert(identifier(name, source).into());
                    }
                }
                continue;
            }
            let Some(name_node) = node.child_by_field_name("name") else {
                continue;
            };
            let name = identifier(name_node, source);
            match node.kind() {
                "class_declaration"
                | "struct_declaration"
                | "interface_declaration"
                | "record_declaration"
                | "delegate_declaration"
                | "enum_declaration" => {
                    self.types.insert(name.into());
                    if declared_namespace(node, tree, source) == CRYPTO_NAMESPACE {
                        self.crypto_types.insert(name.into());
                    }
                }
                "type_parameter" if current => {
                    self.types.insert(name.into());
                }
                "namespace_declaration" | "file_scoped_namespace_declaration" => {
                    let namespace = compact(name_node, source);
                    let mut segments = namespace
                        .split('.')
                        .map(|part| part.trim_start_matches('@'));
                    let first = segments.next();
                    if (node.parent() != Some(tree) && first == Some("System"))
                        || segments.any(|segment| segment == "System")
                    {
                        self.types.insert("System".into());
                    }
                }
                "parameter"
                | "variable_declarator"
                | "property_declaration"
                | "catch_declaration"
                | "declaration_pattern"
                    if current =>
                {
                    self.values.insert(name.into());
                }
                _ => {}
            }
        }
    }

    fn resolves(&self, node: Node<'_>, source: &str, allowed: &[&str], expression: bool) -> bool {
        let spelling = compact(node, source);
        let fully_qualified = spelling.strip_prefix("global::");
        let qualified = fully_qualified.unwrap_or(&spelling);
        if let Some(name) = qualified.strip_prefix("System.Security.Cryptography.") {
            return allowed.contains(&name)
                && !self.crypto_types.contains(name)
                && (fully_qualified.is_some()
                    || (!self.types.contains("System")
                        && !(expression && self.values.contains("System"))));
        }
        self.imported
            && !self.unknown_static_import
            && !self.types.contains("System")
            && allowed.contains(&spelling.as_str())
            && !self.types.contains(&spelling)
            && !(expression && self.values.contains(&spelling))
    }

    fn new_type<'tree>(
        &self,
        node: Node<'tree>,
        source: &str,
        allowed: &[&str],
    ) -> Option<Node<'tree>> {
        if node.kind() != "object_creation_expression" {
            return None;
        }
        let ty = node.child_by_field_name("type")?;
        self.resolves(ty, source, allowed, false).then_some(ty)
    }
}

fn identifier<'source>(node: Node<'_>, source: &'source str) -> &'source str {
    text(node, source).trim_start_matches('@')
}

fn declared_namespace(node: Node<'_>, tree: Node<'_>, source: &str) -> String {
    let mut namespaces: Vec<_> = std::iter::successors(node.parent(), Node::parent)
        .filter(|parent| parent.kind() == "namespace_declaration")
        .filter_map(|parent| parent.child_by_field_name("name"))
        .collect();
    namespaces.extend(
        children(tree)
            .find(|node| node.kind() == "file_scoped_namespace_declaration")
            .and_then(|node| node.child_by_field_name("name")),
    );
    namespaces
        .into_iter()
        .rev()
        .map(|name| compact(name, source))
        .collect::<Vec<_>>()
        .join(".")
}

fn observe_siblings(root: &Path, path: &Path, names: &mut Names) {
    let (Some(directory), Ok(root), Some(mut parser)) = (
        path.parent(),
        root.canonicalize(),
        parser_for(Language::CSharp),
    ) else {
        return;
    };
    let Ok(entries) = root.join(directory).read_dir() else {
        return;
    };
    for entry in entries.flatten() {
        let sibling = directory.join(entry.file_name());
        if sibling == path || sibling.extension().is_none_or(|ext| ext != "cs") {
            continue;
        }
        let Some(source) = read_snapshot_file(&root, &sibling) else {
            continue;
        };
        if let Some(syntax) = parser.parse(&source, None) {
            names.observe(syntax.root_node(), &source, false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
