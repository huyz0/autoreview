use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    children, descendants, location,
    digest_policy::is_224_algorithm,
    rails_config::defines_constant,
    ruby_syntax::{constant_path, import_applies, imports_library, literal_string, local_statement, stable_value},
    text, Rule,
};

const DIGEST: &[&str] = &["Digest", "MD5"];
const OPENSSL_DIGEST: &[&str] = &["OpenSSL", "Digest", "MD5"];

pub(super) const MD5_PASSWORD: Rule = Rule {
    id: "ruby-md5-used-as-password",
    category: "security",
    subcategories: &["crypto.weak"],
    title: "MD5 digest is used as a password value",
    message:
        "Use a password hashing function designed for password storage, such as bcrypt or Argon2.",
    reference: "https://guides.rubyonrails.org/security.html",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains("Digest") && !source.contains("OpenSSL") {
        return Vec::new();
    }
    let imports: Vec<_> = descendants(root)
        .filter(|node| {
            imports_library(*node, source, "digest") || imports_library(*node, source, "openssl")
        })
        .collect();
    if imports.is_empty()
        || defines_constant(root, source, "Digest")
        || defines_constant(root, source, "OpenSSL")
    {
        return Vec::new();
    }

    password_digest_findings(path, source, root, &imports)
}

pub(super) fn digest_224_sites<'tree>(root: Node<'tree>, source: &str) -> Vec<Node<'tree>> {
    let libraries = [
        ("digest", "Digest", &["Digest", "SHA224"][..]),
        ("openssl", "OpenSSL", &["OpenSSL", "Digest", "SHA224"][..]),
    ];
    let imports = libraries.map(|(library, owner, namespace)| {
        let imports = if defines_constant(root, source, owner) {
            Vec::new()
        } else {
            descendants(root).filter(|node| imports_library(*node, source, library)).collect()
        };
        (namespace, imports)
    });
    descendants(root).filter_map(|call| {
        let (receiver, method, arguments) = invocation(call, source)?;
        if call.has_error() {
            return None;
        }
        let uses_import = |index: usize| imports[index].1.iter().any(|import| import_applies(*import, call));
        let variant = ([("new", 0), ("hexdigest", 1), ("digest", 1), ("base64digest", 1)]
            .contains(&(method, arguments.len())))
            && imports.iter().enumerate().any(|(index, (namespace, _))| {
                constant_path(receiver, namespace, source) && uses_import(index)
            });
        if variant {
            return Some(call);
        }
        if !uses_import(1) {
            return None;
        }
        let algorithm = if constant_path(receiver, &["OpenSSL", "Digest"], source)
            && method == "new"
            && (1..=2).contains(&arguments.len())
        {
            arguments.first()?
        } else if constant_path(receiver, &["OpenSSL", "HMAC"], source) {
            match (method, arguments.as_slice()) {
                ("new", [_, algorithm]) | ("hexdigest" | "digest" | "base64digest", [algorithm, _, _]) => algorithm,
                _ => return None,
            }
        } else {
            return None;
        };
        is_224_algorithm(literal_string(*algorithm, source)?).then_some(call)
    }).collect()
}

fn password_digest_findings(
    path: &str,
    source: &str,
    root: Node<'_>,
    imports: &[Node<'_>],
) -> Vec<AgentFinding> {
    let mut findings = Vec::new();
    for sink in descendants(root).filter(|node| node.kind() == "call") {
        let Some(method) = sink.child_by_field_name("method") else {
            continue;
        };
        if text(method, source) != "set_password" {
            continue;
        }
        let Some(args) = sink.child_by_field_name("arguments") else {
            continue;
        };
        let is_md5 = children(args)
            .filter(|argument| !argument.is_extra())
            .any(|argument| md5_hexdigest_value(argument, sink, source, imports));
        if !is_md5 {
            continue;
        }

        let mut anchor = location(path, sink, source);
        anchor.snippet = "Password assignment receives an MD5 digest".into();
        findings.push(MD5_PASSWORD.finding(anchor, Vec::new()));
    }
    findings
}

fn md5_hexdigest_value(
    value: Node<'_>,
    sink: Node<'_>,
    source: &str,
    imports: &[Node<'_>],
) -> bool {
    let value = stable_value(value, sink, source);
    let Some((receiver, method, args)) = invocation(value, source) else {
        return false;
    };
    if method != "hexdigest" {
        return false;
    }
    if md5_class(receiver, value, source, imports) {
        return args.len() == 1;
    }
    if receiver.kind() != "identifier" || !args.is_empty() {
        return false;
    }
    let Some(initializer) = local_initializer(receiver, value, source) else {
        return false;
    };
    let Some((constructor, method, args)) = invocation(initializer, source) else {
        return false;
    };
    method == "new" && args.is_empty() && md5_class(constructor, initializer, source, imports)
}

fn md5_class(receiver: Node<'_>, site: Node<'_>, source: &str, imports: &[Node<'_>]) -> bool {
    [("digest", DIGEST), ("openssl", OPENSSL_DIGEST)]
        .into_iter()
        .any(|(library, name)| {
            constant_path(receiver, name, source)
                && imports.iter().any(|import| {
                    imports_library(*import, source, library) && import_applies(*import, site)
                })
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

fn local_initializer<'tree>(
    reference: Node<'tree>,
    site: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    if reference.kind() != "identifier" {
        return None;
    }
    let name = text(reference, source);
    let (body, statement) = local_statement(site)?;
    let mut initializer = None;
    for previous in children(body).take_while(|part| *part != statement) {
        for node in descendants(previous) {
            if !matches!(node.kind(), "assignment" | "operator_assignment")
                || !node
                    .child_by_field_name("left")
                    .is_some_and(|left| left.kind() == "identifier" && text(left, source) == name)
            {
                continue;
            }
            if node != previous || node.kind() != "assignment" || initializer.is_some() {
                return None;
            }
            initializer = node.child_by_field_name("right");
        }
    }
    initializer
}
