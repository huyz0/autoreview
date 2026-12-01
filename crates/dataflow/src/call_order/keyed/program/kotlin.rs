use tree_sitter::Node;

use crate::lower::site::{children, identifier};

use super::{CallSite, Program, Scope};

mod defaults;
use defaults::parse_default;
pub(in crate::call_order::keyed) use defaults::{DefaultArgument, DefaultValue};

#[derive(Clone, Copy)]
pub(super) struct KotlinName {
    frame: Option<usize>,
    has_defaults: bool,
}

impl KotlinName {
    fn merge(self, other: Self) -> Self {
        Self {
            frame: self.frame.filter(|_| self.frame == other.frame),
            has_defaults: self.has_defaults || other.has_defaults,
        }
    }
}

pub(in crate::call_order::keyed) enum KotlinTarget {
    Positional,
    Declined,
    Bound(usize),
}

impl Program<'_, '_, '_> {
    pub(super) fn index_kotlin_name(
        &mut self,
        node: Node<'_>,
        list: Node<'_>,
        source: &[u8],
        scope: Scope,
    ) {
        if !node
            .parent()
            .is_some_and(|parent| matches!(parent.kind(), "source_file" | "class_body"))
        {
            return;
        }
        let Some(name) = node
            .child_by_field_name("name")
            .and_then(|name| name.utf8_text(source).ok())
        else {
            return;
        };
        // An unsupported signature can still compete with a modeled declaration.
        let has_defaults = list
            .children(&mut list.walk())
            .any(|child| child.kind() == "=");
        self.has_kotlin_defaults |= has_defaults;
        let entry = KotlinName {
            frame: Some(self.frames.len()),
            has_defaults,
        };
        self.kotlin_names
            .entry(scope)
            .or_default()
            .entry(name.to_owned())
            .and_modify(|prior| *prior = prior.merge(entry))
            .or_insert(entry);
    }

    pub(in crate::call_order::keyed) fn kotlin_target(
        &self,
        from: usize,
        name: &str,
        site: &CallSite,
    ) -> KotlinTarget {
        let named = !site.named_arguments.is_empty();
        let fallback = if named {
            KotlinTarget::Declined
        } else {
            KotlinTarget::Positional
        };
        if (!named && !self.has_kotlin_defaults) || !site.local || name.contains(['.', ':']) {
            return fallback;
        }
        let Some(binding) = self.kotlin_binding(from, name, named) else {
            return fallback;
        };
        if !named && !binding.has_defaults {
            return KotlinTarget::Positional;
        }
        // An exact-arity declaration can compete with a longer one through its defaults.
        binding
            .frame
            .filter(|&target| self.can_bind_kotlin_target(from, target, name, site))
            .map_or(KotlinTarget::Declined, KotlinTarget::Bound)
    }

    fn can_bind_kotlin_target(
        &self,
        from: usize,
        target: usize,
        name: &str,
        site: &CallSite,
    ) -> bool {
        let caller = &self.frames[from];
        let callee = &self.frames[target];
        caller.direct_kotlin_calls
            && callee.direct_kotlin_calls
            && callee
                .export
                .as_ref()
                .is_some_and(|export| caller.unit == callee.unit || export.visible)
            && self.unshadowed_root(from, name, site).is_some()
    }

    fn kotlin_binding(&self, from: usize, name: &str, named: bool) -> Option<KotlinName> {
        let frame = &self.frames[from];
        let lookup = |scope, name: &str| self.kotlin_names.get(&scope)?.get(name).copied();
        let local = [frame.scope, Scope::File(frame.unit)]
            .into_iter()
            .filter_map(|scope| lookup(scope, name));
        let imported = self.units[frame.unit].imports.iter().filter_map(|binding| {
            let name = binding.target(name)?;
            if binding.owner.is_some() {
                // A Java static import can compete for a positional Kotlin call.
                return (!named).then_some(KotlinName {
                    frame: None,
                    has_defaults: false,
                });
            }
            let unit = *self.paths.get(binding.path.as_str())?;
            lookup(Scope::File(unit), name)
        });
        local.chain(imported).reduce(KotlinName::merge)
    }
}

pub(super) fn kotlin_parameter_list(node: Node<'_>) -> Option<Node<'_>> {
    (node.kind() == "function_declaration")
        .then(|| children(node).find(|child| child.kind() == "function_value_parameters"))
        .flatten()
}

pub(super) fn kotlin_parameters(
    list: Node<'_>,
    source: &[u8],
) -> Option<(Vec<String>, Vec<DefaultArgument>)> {
    if list.has_error() {
        return None;
    }
    let mut cursor = list.walk();
    let mut parts = list
        .children(&mut cursor)
        .filter(|part| {
            !matches!(
                part.kind(),
                "(" | ")" | "," | "comment" | "line_comment" | "block_comment"
            )
        })
        .peekable();
    let mut params = Vec::new();
    let mut defaults = Vec::new();
    while let Some(parameter) = parts.next() {
        if parameter.kind() != "parameter" {
            return None;
        }
        let mut declaration = children(parameter);
        let name = declaration
            .next()
            .filter(|child| identifier(*child))?
            .utf8_text(source)
            .ok()?;
        let is_string = declaration
            .next()
            .and_then(|ty| ty.utf8_text(source).ok())
            .is_some_and(|ty| matches!(ty, "String" | "kotlin.String"));
        let default = if parts.next_if(|part| part.kind() == "=").is_some() {
            parse_default(parts.next()?, source, &params)
        } else {
            DefaultArgument::Required
        };
        params.push((name, is_string));
        defaults.push(default);
    }
    Some((
        params
            .into_iter()
            .map(|(name, _)| name.to_owned())
            .collect(),
        defaults,
    ))
}

pub(super) fn direct_kotlin_scope(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let Some(name) = node.child_by_field_name("name") else {
        return false;
    };
    if children(node)
        .take_while(|child| *child != name)
        .any(|child| !matches!(child.kind(), "modifiers" | "type_parameters"))
    {
        return false;
    }
    // Implicit receivers can bind a bare name before Kotlin considers imports.
    match parent.kind() {
        "source_file" => true,
        "class_body" => parent.parent().is_some_and(|owner| {
            owner
                .parent()
                .is_some_and(|outer| outer.kind() == "source_file")
                && !children(owner).any(|child| child.kind() == "delegation_specifiers")
                && !children(parent).any(|child| child.kind() == "companion_object")
        }),
        _ => false,
    }
}
