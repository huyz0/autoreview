use std::{
    collections::HashMap,
    ops::Range,
    path::{Path, PathBuf},
};

use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::Location;
use tree_sitter::Node;

use super::{children, descendants, jdk, Hierarchy, Java};
use crate::analyzers::artifact_policy::read_snapshot_file;

const TRUST_MANAGER: &str = "javax.net.ssl.X509TrustManager";
const EXTENDED: &str = "javax.net.ssl.X509ExtendedTrustManager";
const CERTIFICATE: &str = "java.security.cert.X509Certificate";
const AUTH_TYPE: &str = "java.lang.String";

type VerifiedCallbacks = HashMap<(usize, usize), Vec<Location>>;

pub(in crate::analyzers) struct TrustCallbacks {
    root: PathBuf,
    types: Option<Hierarchy>,
    files: HashMap<String, VerifiedCallbacks>,
}

impl TrustCallbacks {
    pub(in crate::analyzers) fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            types: None,
            files: HashMap::new(),
        }
    }

    pub(in crate::analyzers) fn evidence(
        &mut self,
        path: &str,
        range: Range<usize>,
    ) -> Option<Vec<Location>> {
        let path = Path::new(path);
        let relative = if path.is_absolute() {
            path.strip_prefix(&self.root).ok()?
        } else {
            path
        };
        let relative = relative.to_str()?.replace('\\', "/");
        let relative = relative.strip_prefix("./").unwrap_or(&relative);
        let known = self.files.entry(relative.to_owned()).or_insert_with(|| {
            let Some(root) = self.root.canonicalize().ok() else {
                return HashMap::new();
            };
            let Some(source) = read_snapshot_file(&root, Path::new(relative)) else {
                return HashMap::new();
            };
            let Some(tree) =
                parser_for(Language::Java).and_then(|mut parser| parser.parse(&source, None))
            else {
                return HashMap::new();
            };
            if tree.root_node().has_error() {
                return HashMap::new();
            }
            let java = Java::new(relative, &source, &tree);
            let types = self.types.get_or_insert_with(|| Hierarchy::load(&root));
            descendants(java.root)
                .filter(|method| method.kind() == "method_declaration" && !method.has_error())
                .filter_map(|method| {
                    let evidence = callback_evidence(&java, types, method)?;
                    Some(((method.start_byte(), method.end_byte()), evidence))
                })
                .collect()
        });
        known.get(&(range.start, range.end)).cloned()
    }
}

fn callback_evidence<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    method: Node<'tree>,
) -> Option<Vec<Location>> {
    if !matches!(
        java.field(method, "name"),
        Some("checkServerTrusted" | "checkClientTrusted")
    ) || java.field(method, "type") != Some("void")
        || !public_instance_method(method)
    {
        return None;
    }
    let class = method
        .parent()
        .filter(|body| body.kind() == "class_body")?
        .parent()?;
    if std::iter::successors(Some(class), Node::parent).any(|scope| {
        matches!(
            scope.kind(),
            "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
                | "annotation_type_declaration"
        ) && types.owner(java, scope).is_none()
    }) {
        return None;
    }
    let (owner, contract) = contract_type(java, types, class)?;
    let mut args =
        children(method.child_by_field_name("parameters")?).filter(|part| !part.is_extra());
    let chain = parameter_type(args.next()?)?;
    let auth_type = parameter_type(args.next()?)?;
    let element = chain.child_by_field_name("element")?;
    if chain.kind() != "array_type"
        || java.field(chain, "dimensions") != Some("[]")
        || !jdk::type_name_is(java, types, element, CERTIFICATE)
        || !jdk::type_name_is(java, types, auth_type, AUTH_TYPE)
    {
        return None;
    }
    let connection = if let Some(context) = args.next() {
        if contract != EXTENDED || args.next().is_some() {
            return None;
        }
        let context = parameter_type(context)?;
        let expected = ["java.net.Socket", "javax.net.ssl.SSLEngine"]
            .into_iter()
            .find(|expected| jdk::type_name_is(java, types, context, expected))?;
        Some((context, expected))
    } else {
        None
    };
    let mut evidence = vec![java.location(owner)];
    evidence[0].snippet = "JDK X.509 trust-manager type".into();
    for (name, expected) in [
        (owner, contract),
        (element, CERTIFICATE),
        (auth_type, AUTH_TYPE),
    ]
    .into_iter()
    .chain(connection)
    {
        if let Some(import) = jdk::binding_import(java, name, expected) {
            let mut location = java.location(import);
            location.snippet = "JDK trust callback type import".into();
            if !evidence.iter().any(|item| item.range == location.range) {
                evidence.push(location);
            }
        }
    }
    Some(evidence)
}

fn public_instance_method(method: Node<'_>) -> bool {
    let Some(modifiers) = children(method).find(|node| node.kind() == "modifiers") else {
        return false;
    };
    let mut cursor = modifiers.walk();
    let mut public = false;
    for modifier in modifiers.children(&mut cursor) {
        match modifier.kind() {
            "static" => return false,
            "public" => public = true,
            _ => {}
        }
    }
    public
}

fn parameter_type(param: Node<'_>) -> Option<Node<'_>> {
    if param.kind() != "formal_parameter" || param.child_by_field_name("dimensions").is_some() {
        return None;
    }
    param.child_by_field_name("type")
}

fn contract_type<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    owner: Node<'tree>,
) -> Option<(Node<'tree>, &'static str)> {
    match owner.kind() {
        "object_creation_expression" => {
            let name = owner.child_by_field_name("type")?;
            [TRUST_MANAGER, EXTENDED]
                .into_iter()
                .find(|qualified| jdk::type_name_is(java, types, name, qualified))
                .map(|qualified| (name, qualified))
        }
        "class_declaration" => {
            if let Some(name) = owner
                .child_by_field_name("superclass")
                .and_then(|node| children(node).find(|part| !part.is_extra()))
            {
                if jdk::type_name_is(java, types, name, EXTENDED) {
                    return Some((name, EXTENDED));
                }
            }
            let interfaces = owner.child_by_field_name("interfaces")?;
            let list = children(interfaces).find(|node| node.kind() == "type_list")?;
            children(list)
                .find(|name| jdk::type_name_is(java, types, *name, TRUST_MANAGER))
                .map(|name| (name, TRUST_MANAGER))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_jdk_owner_signatures_and_refuses_unrelated_or_unbound_methods() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let source = r#"import java.security.cert.X509Certificate;
import javax.net.ssl.X509TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import java.net.Socket;
class Direct implements X509TrustManager {
    public void checkServerTrusted(X509Certificate[] chain, String mode) {}
    public void checkClientTrusted(X509Certificate[] chain, String mode, Socket socket) {}
}
abstract class Extended extends X509ExtendedTrustManager {
    public void checkServerTrusted(X509Certificate[] chain, String mode, Socket socket) {}
    public static void checkClientTrusted(X509Certificate[] chain, String mode) {}
    public void checkClientTrusted(X509Certificate[] chain, String mode, SSLEngine engine) {}
    class Inner {
        public void checkServerTrusted(X509Certificate[] chain, String mode) {}
    }
}
class Unrelated {
    public void checkServerTrusted(X509Certificate[] chain, String mode) {}
}
class WithAnonymous {
    X509TrustManager manager = new X509TrustManager() {
        class X509Certificate {}
        public void checkServerTrusted(X509Certificate[] chain, String mode) {}
        public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String mode) {}
    };
}
"#;
        let path = "Trust.java";
        std::fs::write(root.join(path), source).unwrap();
        let tree = parser_for(Language::Java)
            .unwrap()
            .parse(source, None)
            .unwrap();
        let mut proof = TrustCallbacks::new(root);
        let matched: Vec<_> = descendants(tree.root_node())
            .filter(|node| node.kind() == "method_declaration")
            .filter_map(|node| {
                proof.evidence(path, node.byte_range())?;
                Some(node.start_position().row + 1)
            })
            .collect();
        assert_eq!(matched, [6, 10, 24]);
    }
}
