use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::Node;

use super::values::{self, Derive, RustValueMember};
use super::{exports, signature, CallSite, Export, KeyedUnit, Program, Scope};

#[derive(Default)]
pub(super) struct Associated {
    targets: BTreeMap<(usize, String, String, usize), Option<usize>>,
    local_types: BTreeSet<(usize, String)>,
    variants: BTreeSet<(usize, String, String)>,
    derives: BTreeMap<(usize, String), Derive>,
}

impl Program<'_, '_, '_> {
    pub(super) fn resolve_named(
        &self,
        from: usize,
        name: &str,
        root: &str,
        site: &CallSite,
        arity: usize,
    ) -> Option<usize> {
        let frame = &self.frames[from];
        if site.local {
            if let Some(local) = self
                .targets
                .get(&(frame.scope, name.into(), arity))
                .or_else(|| {
                    self.targets
                        .get(&(Scope::File(frame.unit), name.into(), arity))
                })
            {
                return *local;
            }
        } else if root == name {
            return None;
        }
        let resolution = self.resolve_import(
            frame.unit,
            name,
            arity,
            &mut exports::ResolutionContext::default(),
        );
        if let Some(reason) = resolution.limitation() {
            self.unresolved
                .borrow_mut()
                .insert((from, site.start, reason));
        }
        resolution.unique()
    }
}

impl Associated {
    pub(super) fn index_types(&mut self, unit: usize, input: &KeyedUnit<'_, '_, '_>) {
        if let Some(function) = input.functions.first() {
            let root = std::iter::successors(Some(function.node), |node| node.parent())
                .last()
                .unwrap();
            if root.kind() == "source_file" {
                signature::record_local_types(root, input.source, unit, &mut self.local_types);
                values::record_local_variants(root, input.source, unit, &mut self.variants);
                values::record_local_derives(root, input.source, unit, &mut self.derives);
            }
        }
    }

    pub(super) fn register(
        &mut self,
        unit: usize,
        declaration: (Node<'_>, &[u8]),
        name: &str,
        arity: usize,
        index: usize,
    ) {
        let (node, source) = declaration;
        if let Some(owner) = signature::local_rust_associated_owner(node, source) {
            self.targets
                .entry((unit, owner, name.to_owned(), arity))
                .and_modify(|target| *target = None)
                .or_insert(Some(index));
        }
    }

    fn has_inherent(&self, unit: usize, owner: &str, method: &str) -> bool {
        self.targets
            .keys()
            .any(|(target_unit, target_owner, name, _)| {
                *target_unit == unit && target_owner == owner && name == method
            })
    }

    /// How `Owner::member`, with `Owner` declared in `unit`, builds a value
    /// instead of calling a helper. An inherent function of the same name
    /// takes precedence over a derived method.
    pub(super) fn value_member(
        &self,
        unit: usize,
        owner: &str,
        member: &str,
    ) -> Option<RustValueMember> {
        let key = (unit, owner.to_owned());
        if self
            .variants
            .contains(&(unit, owner.to_owned(), member.to_owned()))
        {
            return Some(RustValueMember::Variant);
        }
        if self.has_inherent(unit, owner, member) {
            return None;
        }
        self.derives.get(&key)?.provides(member)
    }

    // None means the call is not a known local associated call. Some(None)
    // denotes a local or Self call whose target is ambiguous or unsupported.
    pub(super) fn lookup(
        &self,
        unit: usize,
        export: Option<&Export>,
        name: &str,
        arity: usize,
    ) -> Option<Option<usize>> {
        let (owner, method) = name.split_once("::")?;
        if method.contains(':') {
            return None;
        }
        let owner = if owner == "Self" {
            let Some(owner) = export.and_then(|export| export.owner.as_deref()) else {
                return Some(None);
            };
            owner
        } else {
            owner
        };
        if let Some(target) = self
            .targets
            .get(&(unit, owner.to_owned(), method.to_owned(), arity))
        {
            return Some(*target);
        }
        self.local_types
            .contains(&(unit, owner.to_owned()))
            .then_some(None)
    }
}
