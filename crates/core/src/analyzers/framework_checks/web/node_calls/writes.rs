use std::collections::HashMap;

use super::{children, descendants, string_literal, unparenthesized, Node, NodeCalls};

pub(in crate::analyzers::framework_checks) struct BindingWrites<'s> {
    writes: HashMap<usize, Vec<Mutation<'s>>>,
    namespace_writes: HashMap<&'static str, Vec<Option<&'s str>>>,
    export_writes: HashMap<(&'static str, &'s str), Vec<Option<&'s str>>>,
}

#[derive(Clone, Copy)]
enum Mutation<'s> {
    Binding,
    Member(Option<&'s str>),
}

impl<'s> BindingWrites<'s> {
    pub fn new<'t>(
        root: Node<'t>,
        calls: &NodeCalls<'t, 's>,
        tracked_modules: &[&'static str],
    ) -> Self {
        let mut result = Self {
            writes: HashMap::new(),
            namespace_writes: HashMap::new(),
            export_writes: HashMap::new(),
        };
        for node in descendants(root) {
            let target = match node.kind() {
                "assignment_expression" | "augmented_assignment_expression" => {
                    node.child_by_field_name("left")
                }
                "for_in_statement" if super::super::loop_binding_kind(node).is_none() => {
                    node.child_by_field_name("left")
                }
                "update_expression" => node.child_by_field_name("argument"),
                "unary_expression"
                    if node
                        .child_by_field_name("operator")
                        .is_some_and(|op| op.kind() == "delete") =>
                {
                    node.child_by_field_name("argument")
                }
                _ => None,
            };
            if let Some(target) = target {
                result.record(target, calls, tracked_modules);
            }
        }
        result
    }

    pub fn reassigned(&self, binding: Node<'_>) -> bool {
        self.changed(binding, |mutation| matches!(mutation, Mutation::Binding))
    }

    fn changed(&self, binding: Node<'_>, affected: impl Fn(&Mutation<'s>) -> bool) -> bool {
        self.writes
            .get(&binding.id())
            .is_some_and(|writes| writes.iter().any(affected))
    }

    pub fn member_changed(&self, binding: Node<'_>, affected: impl Fn(&str) -> bool) -> bool {
        self.changed(binding, |mutation| match mutation {
            Mutation::Binding | Mutation::Member(None) => true,
            Mutation::Member(Some(name)) => affected(name),
        })
    }

    pub fn member_written(&self, binding: Node<'_>, affected: impl Fn(&str) -> bool) -> bool {
        self.changed(binding, |mutation| match mutation {
            Mutation::Binding => false,
            Mutation::Member(name) => name.is_none_or(&affected),
        })
    }

    pub fn namespace_member_changed(
        &self,
        modules: &[&str],
        affected: impl Fn(&str) -> bool,
    ) -> bool {
        modules.iter().any(|module| {
            self.namespace_writes
                .get(module)
                .is_some_and(|writes| writes.iter().any(|member| member.is_none_or(&affected)))
        })
    }

    pub fn export_member_changed(
        &self,
        modules: &[&str],
        export: &str,
        affected: impl Fn(&str) -> bool,
    ) -> bool {
        self.export_writes.iter().any(|((module, name), writes)| {
            modules.contains(module)
                && *name == export
                && writes.iter().any(|member| member.is_none_or(&affected))
        })
    }

    fn record<'t>(
        &mut self,
        target: Node<'t>,
        calls: &NodeCalls<'t, 's>,
        tracked_modules: &[&'static str],
    ) {
        match target.kind() {
            "object_pattern" | "array_pattern" | "rest_pattern" | "parenthesized_expression" => {
                for part in children(target) {
                    self.record(part, calls, tracked_modules);
                }
                return;
            }
            "pair_pattern" | "assignment_pattern" | "object_assignment_pattern" => {
                let field = if target.kind() == "pair_pattern" {
                    "value"
                } else {
                    "left"
                };
                if let Some(part) = target.child_by_field_name(field) {
                    self.record(part, calls, tracked_modules);
                }
                return;
            }
            _ => {}
        }
        let mut reference = target;
        let mut mutation = Mutation::Binding;
        while let Some(value) = unparenthesized(reference) {
            reference = value;
            while let Some(object) = reference.child_by_field_name("object") {
                let member = match reference.kind() {
                    "member_expression" => calls.member(reference).map(|(_, name)| name),
                    "subscript_expression" => reference
                        .child_by_field_name("index")
                        .and_then(|index| string_literal(index, calls.source)),
                    _ => return,
                };
                mutation = Mutation::Member(member);
                let Some(object) = unparenthesized(object) else {
                    return;
                };
                reference = object;
            }
            if let Mutation::Member(member) = mutation {
                if let Some(module) = calls.namespace_module(reference, tracked_modules) {
                    self.namespace_writes
                        .entry(module)
                        .or_default()
                        .push(member);
                } else if !tracked_modules.is_empty() {
                    if let Some((module, export)) = calls
                        .resolve_reference(reference, tracked_modules)
                        .or_else(|| calls.required_namespace_export(reference, tracked_modules))
                    {
                        self.export_writes
                            .entry((module, export))
                            .or_default()
                            .push(member);
                    }
                }
            }
            let Some(binding) = calls.unique_reference_binding(reference) else {
                break;
            };
            self.writes.entry(binding.id()).or_default().push(mutation);
            if matches!(mutation, Mutation::Binding) {
                break;
            }
            let Some(initializer) = calls.declared_initializer(reference) else {
                break;
            };
            reference = initializer;
        }
    }
}
