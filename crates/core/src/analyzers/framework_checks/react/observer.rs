use std::collections::HashSet;

use super::super::web::ambient::{Ambient, Environment};
use super::super::web::node_calls::{unparenthesized, BindingWrites, NodeCalls};
use super::{children, descendants, first_argument, location, AgentFinding, Node, Rule};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "react-effect-observer-not-disconnected",
    category: "correctness",
    subcategories: &["frontend.effect-cleanup"],
    title: "React effect leaves an observer active",
    message: "Disconnect this observer in the effect cleanup. The locally owned observer starts observing here and has no teardown in this effect.",
    reference: "https://react.dev/reference/react/useEffect",
};

pub(super) struct Observers<'a, 'tree, 'src> {
    calls: &'a NodeCalls<'tree, 'src>,
    writes: &'a BindingWrites<'src>,
    ambient: Ambient<'a, 'tree, 'src>,
    source: &'src str,
}

impl<'a, 'tree, 'src> Observers<'a, 'tree, 'src> {
    pub(super) fn new(
        root: Node<'tree>,
        calls: &'a NodeCalls<'tree, 'src>,
        source: &'src str,
        writes: &'a BindingWrites<'src>,
    ) -> Self {
        Self {
            calls,
            writes,
            ambient: Ambient::new(root, calls, source, writes, Environment::Browser),
            source,
        }
    }

    pub(super) fn findings(&self, path: &str, setup: Node<'tree>) -> Vec<AgentFinding> {
        let Some(body) = setup
            .child_by_field_name("body")
            .filter(|body| body.kind() == "statement_block")
        else {
            return Vec::new();
        };
        children(body)
            .filter_map(|statement| {
                let (binding, construct) = self.local_observer(statement)?;
                let observed = self.unreleased_observation(body, binding)?;
                Some(RULE.finding(
                    location(path, observed, self.source),
                    vec![location(path, construct, self.source)],
                ))
            })
            .collect()
    }

    fn local_observer(&self, statement: Node<'tree>) -> Option<(Node<'tree>, Node<'tree>)> {
        if statement.kind() != "lexical_declaration" || statement.child(0)?.kind() != "const" {
            return None;
        }
        let mut declarations = children(statement).filter(|node| node.kind() != "comment");
        let declaration = declarations.next()?;
        if declarations.next().is_some()
            || declaration.child_by_field_name("name")?.kind() != "identifier"
        {
            return None;
        }
        let value = unparenthesized(declaration.child_by_field_name("value")?)?;
        if value.kind() != "new_expression" {
            return None;
        }
        let constructor = value.child_by_field_name("constructor")?;
        let callback = unparenthesized(first_argument(value)?)?;
        if !private_callback(callback) {
            return None;
        }
        matches!(
            self.ambient.name(constructor),
            Some("IntersectionObserver" | "MutationObserver" | "ResizeObserver")
        )
        .then_some((declaration.child_by_field_name("name")?, value))
    }

    fn unreleased_observation(
        &self,
        body: Node<'tree>,
        binding: Node<'tree>,
    ) -> Option<Node<'tree>> {
        let bindings = self.observer_bindings(body, binding);
        if bindings
            .iter()
            .any(|binding| self.writes.reassigned(*binding))
        {
            return None;
        }
        let mut observed = None;
        for node in descendants(body)
            .filter(|node| matches!(node.kind(), "identifier" | "shorthand_property_identifier"))
        {
            let Some(binding) = self
                .calls
                .unique_binding(node)
                .filter(|binding| bindings.contains(binding))
            else {
                continue;
            };
            if node == binding {
                continue;
            }
            let owner = enclosing_use(node)?;
            if immutable_alias(owner, node).is_some_and(|alias| bindings.contains(&alias)) {
                continue;
            }
            let call = observer_call(owner, node)?;
            // Unknown operations and any teardown may release or transfer ownership.
            let method = owner.child_by_field_name("property")?;
            match super::text(method, self.source) {
                "observe" if first_argument(call).is_some() => {
                    if direct_setup_observation(call, body) {
                        observed.get_or_insert(call);
                    }
                }
                "takeRecords" => {}
                _ => return None,
            }
        }
        observed
    }

    fn observer_bindings(&self, body: Node<'tree>, binding: Node<'tree>) -> HashSet<Node<'tree>> {
        let mut bindings = HashSet::from([binding]);
        for declaration in descendants(body).filter(|node| node.kind() == "variable_declarator") {
            let Some(value) = declaration
                .child_by_field_name("value")
                .and_then(unparenthesized)
            else {
                continue;
            };
            let Some(alias) = immutable_alias(declaration, value) else {
                continue;
            };
            if self
                .calls
                .unique_binding(value)
                .is_some_and(|owner| bindings.contains(&owner))
            {
                bindings.insert(alias);
            }
        }
        bindings
    }
}

fn enclosing_use(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(parent) = node.parent() {
        if parent.kind() != "parenthesized_expression" {
            return Some(parent);
        }
        node = parent;
    }
    None
}

fn immutable_alias<'tree>(declaration: Node<'tree>, reference: Node<'tree>) -> Option<Node<'tree>> {
    if declaration.kind() != "variable_declarator"
        || declaration
            .child_by_field_name("value")
            .and_then(unparenthesized)
            != Some(reference)
        || declaration
            .parent()
            .and_then(|parent| parent.child(0))
            .is_none_or(|kind| kind.kind() != "const")
    {
        return None;
    }
    declaration
        .child_by_field_name("name")
        .filter(|name| name.kind() == "identifier")
}

fn observer_call<'t>(member: Node<'t>, receiver: Node<'t>) -> Option<Node<'t>> {
    if member.kind() != "member_expression"
        || member
            .child_by_field_name("object")
            .and_then(unparenthesized)
            != Some(receiver)
    {
        return None;
    }
    let call = member.parent()?;
    (call.kind() == "call_expression" && call.child_by_field_name("function") == Some(member))
        .then_some(call)
}

fn private_callback(callback: Node<'_>) -> bool {
    // The platform passes the observer as argument two and as the receiver.
    // An opaque callback could disconnect it without using our local binding.
    if callback.kind() != "arrow_function" {
        return false;
    }
    callback
        .child_by_field_name("parameters")
        .is_none_or(|parameters| {
            let mut parameters = children(parameters).filter(|node| node.kind() != "comment");
            let first = parameters.next();
            parameters.next().is_none()
                && first.is_none_or(|parameter| {
                    let binding = parameter
                        .child_by_field_name("pattern")
                        .unwrap_or(parameter);
                    binding.kind() == "identifier"
                })
        })
}

fn direct_setup_observation(call: Node<'_>, body: Node<'_>) -> bool {
    let Some(statement) = call
        .parent()
        .filter(|node| node.kind() == "expression_statement")
    else {
        return false;
    };
    statement.parent() == Some(body)
        && children(body)
            .take_while(|node| *node != statement)
            .all(|node| {
                matches!(
                    node.kind(),
                    "lexical_declaration" | "expression_statement" | "empty_statement" | "comment"
                )
            })
}
