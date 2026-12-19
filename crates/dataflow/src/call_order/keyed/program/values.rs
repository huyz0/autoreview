//! Rust `Type::member` paths that build a value instead of calling a helper:
//! enum variant constructors and methods that a standard derive provides.

use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::Node;

use super::signature::{attribute_name, has_conditional_attributes, outer_attributes};
use crate::lower::site::children;

/// Methods a standard derive provides, by trait name. A call such as
/// `Type::default()` on a type that derives `Default` runs derived code,
/// which only calls the same trait method on the type's fields.
const DERIVED_METHODS: &[(&str, &[&str])] = &[
    ("Default", &["default"]),
    ("Clone", &["clone", "clone_from"]),
    ("PartialEq", &["eq", "ne"]),
    ("PartialOrd", &["partial_cmp", "lt", "le", "gt", "ge"]),
    ("Ord", &["cmp", "max", "min", "clamp"]),
    ("Hash", &["hash"]),
    ("Debug", &["fmt"]),
];

/// Field types whose standard trait impls never run code from the crate.
const STD_TYPES: &[&str] = &[
    "String",
    "Option",
    "Vec",
    "Box",
    "HashMap",
    "HashSet",
    "BTreeMap",
    "BTreeSet",
    "VecDeque",
    "PathBuf",
    "Path",
    "Duration",
    "Instant",
    "SystemTime",
];

/// The standard derives of one type.
pub(super) struct Derive {
    traits: BTreeSet<String>,
    /// Every field has a standard type, so derived code cannot reach
    /// anything in the crate.
    inert: bool,
}

/// How `Owner::member` builds a value, if it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustValueMember {
    /// An enum variant constructor: never a call.
    Variant,
    /// A derived method of a type whose fields all have standard types.
    InertDerive,
    /// A derived method that may call the same method on a field type
    /// declared in the crate.
    Derive,
}

impl Derive {
    pub(super) fn provides(&self, member: &str) -> Option<RustValueMember> {
        DERIVED_METHODS
            .iter()
            .any(|(name, methods)| self.traits.contains(*name) && methods.contains(&member))
            .then_some(if self.inert {
                RustValueMember::InertDerive
            } else {
                RustValueMember::Derive
            })
    }
}

/// Classifies `Owner::member` against the declarations of one Rust file.
/// Whether a non-inert derived method can still reach a rule's API through
/// a field's manual trait impl is for the caller to decide.
pub fn rust_value_member(
    root: Node<'_>,
    source: &[u8],
    owner: &str,
    member: &str,
) -> Option<RustValueMember> {
    let mut variants = BTreeSet::new();
    record_local_variants(root, source, 0, &mut variants);
    if variants.contains(&(0, owner.to_owned(), member.to_owned())) {
        return Some(RustValueMember::Variant);
    }
    let mut derives = BTreeMap::new();
    record_local_derives(root, source, 0, &mut derives);
    derives.get(&(0, owner.to_owned()))?.provides(member)
}

/// Records the variants of each top-level enum in a Rust source file.
pub(super) fn record_local_variants(
    root: Node<'_>,
    source: &[u8],
    unit: usize,
    variants: &mut BTreeSet<(usize, String, String)>,
) {
    for item in children(root).filter(|item| item.kind() == "enum_item") {
        let (Some(owner), Some(body)) = (name(item, source), item.child_by_field_name("body"))
        else {
            continue;
        };
        for variant in children(body).filter(|node| node.kind() == "enum_variant") {
            if let Some(variant) = name(variant, source) {
                variants.insert((unit, owner.clone(), variant));
            }
        }
    }
}

/// Records the standard traits each top-level struct or enum derives.
pub(super) fn record_local_derives(
    root: Node<'_>,
    source: &[u8],
    unit: usize,
    derives: &mut BTreeMap<(usize, String), Derive>,
) {
    let mut seen = BTreeSet::new();
    for item in children(root) {
        let Some(owner) = name(item, source) else {
            continue;
        };
        // A name declared twice (say, under different `cfg`s) is ambiguous.
        if !seen.insert(owner.clone()) {
            derives.remove(&(unit, owner));
            continue;
        }
        if matches!(item.kind(), "struct_item" | "enum_item")
            && !has_conditional_attributes(item, source)
        {
            let traits = derived_traits(item, source);
            if !traits.is_empty() {
                let inert = std_fields(item, source);
                derives.insert((unit, owner), Derive { traits, inert });
            }
        }
    }
}

fn name(node: Node<'_>, source: &[u8]) -> Option<String> {
    node.child_by_field_name("name")
        .and_then(|name| name.utf8_text(source).ok())
        .map(str::to_owned)
}

/// The standard traits an item derives, such as `Default` or `Clone`.
fn derived_traits(node: Node<'_>, source: &[u8]) -> BTreeSet<String> {
    let mut traits = BTreeSet::new();
    for item in outer_attributes(node) {
        if attribute_name(item, source) != Some("derive") {
            continue;
        }
        let Some(list) = item
            .utf8_text(source)
            .ok()
            .and_then(|text| text.split_once('('))
            .and_then(|(_, rest)| rest.rsplit_once(')'))
            .map(|(list, _)| list)
        else {
            continue;
        };
        for name in list.split(',') {
            let name = name.trim();
            let name = name.rsplit("::").next().unwrap_or(name);
            if !name.is_empty() {
                traits.insert(name.to_owned());
            }
        }
    }
    traits
}

/// Whether every type named in the item's fields is primitive or standard.
fn std_fields(item: Node<'_>, source: &[u8]) -> bool {
    let Some(body) = item.child_by_field_name("body") else {
        return true;
    };
    let mut pending = vec![body];
    while let Some(node) = pending.pop() {
        match node.kind() {
            "type_identifier" => {
                if !node
                    .utf8_text(source)
                    .is_ok_and(|name| STD_TYPES.contains(&name))
                {
                    return false;
                }
            }
            "scoped_type_identifier" => {
                let text = node.utf8_text(source).unwrap_or_default();
                let last = text.rsplit("::").next().unwrap_or_default();
                if !(text.starts_with("std::") && STD_TYPES.contains(&last)) {
                    return false;
                }
            }
            // Attributes inside the body (say, `#[serde(default = "f")]`)
            // are not field types.
            "attribute_item" | "macro_invocation" => {}
            _ => pending.extend(children(node)),
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classify(source: &str, owner: &str, member: &str) -> Option<RustValueMember> {
        let mut parser =
            autoreview_langsupport::parser_for(autoreview_langsupport::Language::Rust).unwrap();
        let tree = parser.parse(source, None).unwrap();
        rust_value_member(tree.root_node(), source.as_bytes(), owner, member)
    }

    #[test]
    fn classifies_variants_and_derived_methods() {
        let source = "#[derive(Debug, Clone, Default)]\npub struct Usage { pub tokens: u64, pub usd: Option<f64>, pub names: Vec<String> }\n#[derive(Default)]\npub struct Wrapper { usage: Usage }\npub enum Kind { One(u8), Two }\n";
        assert_eq!(
            classify(source, "Usage", "default"),
            Some(RustValueMember::InertDerive)
        );
        assert_eq!(
            classify(source, "Usage", "clone"),
            Some(RustValueMember::InertDerive)
        );
        assert_eq!(
            classify(source, "Wrapper", "default"),
            Some(RustValueMember::Derive)
        );
        assert_eq!(
            classify(source, "Kind", "Two"),
            Some(RustValueMember::Variant)
        );
        assert_eq!(classify(source, "Usage", "new"), None);
        assert_eq!(classify(source, "Wrapper", "clone"), None);
    }

    #[test]
    fn conditional_or_repeated_types_have_no_derived_methods() {
        let conditional = "#[cfg(test)]\n#[derive(Default)]\npub struct Usage;\n";
        assert_eq!(classify(conditional, "Usage", "default"), None);
        let repeated = "#[derive(Default)]\npub struct Usage;\npub struct Usage;\n";
        assert_eq!(classify(repeated, "Usage", "default"), None);
    }
}
