use std::collections::HashSet;

use tree_sitter::Node;

use super::node_calls::{
    literal_property, string_literal, unparenthesized, BindingWrites, NodeCalls,
};
use super::string_flow::meaningful_children;
use crate::analyzers::framework_checks::{descendants, text};

#[derive(Clone, Copy)]
pub(in crate::analyzers::framework_checks) enum Environment {
    Browser,
    Node,
}

pub(in crate::analyzers::framework_checks) struct Ambient<'a, 'tree, 'source> {
    calls: &'a NodeCalls<'tree, 'source>,
    source: &'source str,
    writes: &'a BindingWrites<'source>,
    environment: Environment,
    changed: HashSet<Option<&'source str>>,
}

impl<'a, 'tree, 'source> Ambient<'a, 'tree, 'source> {
    pub fn new(
        root: Node<'tree>,
        calls: &'a NodeCalls<'tree, 'source>,
        source: &'source str,
        writes: &'a BindingWrites<'source>,
        environment: Environment,
    ) -> Self {
        let mut ambient = Self {
            calls,
            source,
            writes,
            environment,
            changed: HashSet::new(),
        };
        let mut changed = HashSet::new();
        for node in descendants(root) {
            if let Some(target) = write_target(node) {
                ambient.record_target(target, &mut changed);
            } else if node.kind() == "call_expression" {
                ambient.record_reflection(node, &mut changed);
            }
        }
        ambient.changed = changed;
        ambient
    }

    pub fn name(&self, value: Node<'tree>) -> Option<&'source str> {
        let (owner, property) = self.reference(value)?;
        let property = property?;
        (self.property_intact(property)
            && owner.is_none_or(|name| !self.changed.contains(&Some(name))))
        .then_some(property)
    }

    pub fn property_intact(&self, name: &str) -> bool {
        !self.changed.contains(&None) && !self.changed.contains(&Some(name))
    }

    pub fn reflected_property_changed(&self, root: Node<'tree>, property: &str) -> bool {
        descendants(root).any(|call| {
            if call.kind() != "call_expression" {
                return false;
            }
            let Some((owner, method)) = call
                .child_by_field_name("function")
                .and_then(|callee| self.reflective_member(callee))
            else {
                return false;
            };
            let Some(arguments) = call.child_by_field_name("arguments") else {
                return false;
            };
            let mut args = meaningful_children(arguments);
            if args
                .next()
                .and_then(|target| self.global_object(target))
                .is_none()
            {
                return false;
            }
            match (owner, method) {
                ("Object", "defineProperty")
                | ("Reflect", "set" | "defineProperty" | "deleteProperty") => args
                    .next()
                    .and_then(|key| string_literal(key, self.source))
                    .is_none_or(|key| key == property),
                ("Object", "assign" | "defineProperties") => args.any(|properties| {
                    !matches!(
                        literal_property(properties, property, self.source),
                        Some(None)
                    )
                }),
                _ => false,
            }
        })
    }

    fn reflective_member(&self, callee: Node<'tree>) -> Option<(&'source str, &'source str)> {
        let callee = unparenthesized(callee)?;
        let mut owner = callee.child_by_field_name("object")?;
        let method = match callee.kind() {
            "member_expression" => text(callee.child_by_field_name("property")?, self.source),
            "subscript_expression" => {
                string_literal(callee.child_by_field_name("index")?, self.source)?
            }
            _ => return None,
        };
        for _ in 0..12 {
            let binding = self.name(owner);
            if let Some(name @ ("Object" | "Reflect")) = binding {
                return Some((name, method));
            }
            owner = self.calls.stable_initializer(owner, self.writes)?;
        }
        None
    }

    fn reference(
        &self,
        value: Node<'tree>,
    ) -> Option<(Option<&'source str>, Option<&'source str>)> {
        let value = unparenthesized(value)?;
        if matches!(
            value.kind(),
            "identifier" | "shorthand_property_identifier_pattern"
        ) && self.calls.unshadowed(value)
        {
            return Some((None, Some(text(value, self.source))));
        }
        let owner = self.global_object(value.child_by_field_name("object")?)?;
        let key = match value.kind() {
            "member_expression" => value
                .child_by_field_name("property")
                .map(|key| text(key, self.source)),
            "subscript_expression" => {
                string_literal(value.child_by_field_name("index")?, self.source)
            }
            _ => return None,
        };
        Some((Some(owner), key))
    }

    fn global_object(&self, mut value: Node<'tree>) -> Option<&'source str> {
        for _ in 0..12 {
            value = unparenthesized(value)?;
            let name = text(value, self.source);
            if (name == "globalThis"
                || match self.environment {
                    Environment::Browser => matches!(name, "window" | "self"),
                    Environment::Node => name == "global",
                })
                && self.calls.unshadowed(value)
            {
                return Some(name);
            }
            value = self.calls.stable_initializer(value, self.writes)?;
        }
        None
    }

    fn record_target(&self, target: Node<'tree>, changed: &mut HashSet<Option<&'source str>>) {
        match target.kind() {
            "object_pattern" | "array_pattern" | "rest_pattern" | "parenthesized_expression" => {
                meaningful_children(target).for_each(|part| self.record_target(part, changed))
            }
            "pair_pattern" | "assignment_pattern" | "object_assignment_pattern" => {
                let field = if target.kind() == "pair_pattern" {
                    "value"
                } else {
                    "left"
                };
                if let Some(part) = target.child_by_field_name(field) {
                    self.record_target(part, changed);
                }
            }
            _ => {
                if let Some((_, member)) = self.reference(target) {
                    changed.insert(member);
                }
            }
        }
    }

    fn record_reflection(&self, call: Node<'tree>, changed: &mut HashSet<Option<&'source str>>) {
        let Some((owner, method)) = call
            .child_by_field_name("function")
            .and_then(|callee| self.calls.member(callee))
        else {
            return;
        };
        if !self.calls.unshadowed(owner)
            || !matches!(text(owner, self.source), "Object" | "Reflect")
        {
            return;
        }
        let owner = text(owner, self.source);
        let Some(arguments) = call.child_by_field_name("arguments") else {
            return;
        };
        let mut args = meaningful_children(arguments);
        if args
            .next()
            .and_then(|target| self.global_object(target))
            .is_none()
        {
            return;
        }
        match (owner, method) {
            ("Object", "defineProperty")
            | ("Reflect", "set" | "defineProperty" | "deleteProperty") => {
                changed.insert(args.next().and_then(|key| string_literal(key, self.source)));
            }
            ("Object", "assign" | "defineProperties") => {
                for properties in args {
                    for key in [
                        "eval",
                        "Function",
                        "setTimeout",
                        "setInterval",
                        "location",
                        "URLSearchParams",
                        "URL",
                        "decodeURI",
                        "decodeURIComponent",
                        "fetch",
                        "open",
                        "top",
                        "parent",
                        "opener",
                        "String",
                        "window",
                        "self",
                        "globalThis",
                        "global",
                    ] {
                        match literal_property(properties, key, self.source) {
                            Some(Some(_)) => {
                                changed.insert(Some(key));
                            }
                            Some(None) => {}
                            None => {
                                changed.insert(None);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

pub(in crate::analyzers::framework_checks) fn write_target(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "assignment_expression" | "augmented_assignment_expression" => {
            node.child_by_field_name("left")
        }
        "for_in_statement" if super::loop_binding_kind(node).is_none() => {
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
    }
}
