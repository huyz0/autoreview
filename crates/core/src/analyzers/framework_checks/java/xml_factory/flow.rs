use std::collections::BTreeMap;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    super::{bindings, children, class_members, containing, modifiers, Java},
    literal, setting, unwrapped, Factory, Family, Value, RULE,
};

#[derive(Clone, Default)]
pub(super) struct State<'t> {
    bindings: BTreeMap<usize, usize>,
    factories: BTreeMap<usize, Factory<'t>>,
}

impl<'t> State<'t> {
    pub(super) fn retain_seed_fields(&mut self, field_keys: impl Iterator<Item = usize>) {
        let fields: std::collections::BTreeSet<_> = field_keys.collect();
        self.bindings.retain(|binding, _| fields.contains(binding));
        let identities: std::collections::BTreeSet<_> = self.bindings.values().copied().collect();
        self.factories.retain(|identity, factory| {
            // A method that never reads the field must not report its initializer settings.
            factory.processor_created = true;
            identities.contains(identity)
        });
    }

    fn join(mut self, other: &Self) -> Self {
        self.bindings
            .retain(|binding, factory| other.bindings.get(binding) == Some(factory));
        self.factories.retain(|identity, factory| {
            let Some(incoming) = other.factories.get(identity) else {
                return false;
            };
            factory.processor_created |= incoming.processor_created;
            for (key, (value, _)) in &mut factory.settings {
                if incoming.settings.get(key).map(|(other, _)| *other) != Some(*value) {
                    *value = Value::Unresolved;
                }
            }
            for (&key, (_, node)) in &incoming.settings {
                factory
                    .settings
                    .entry(key)
                    .or_insert((Value::Unresolved, *node));
            }
            true
        });
        self
    }
}

pub(super) struct Analyzer<'a, 't> {
    pub(super) java: &'a Java<'t>,
    pub(super) findings: &'a mut BTreeMap<usize, AgentFinding>,
}

impl<'t> Analyzer<'_, 't> {
    pub(super) fn seed_field(&mut self, binding: Node<'t>, state: &mut State<'t>) {
        self.expression(binding, state);
    }

    pub(super) fn statement(&mut self, node: Node<'t>, state: &mut State<'t>) -> bool {
        match node.kind() {
            "block" | "constructor_body" => {
                children(node).all(|child| self.statement(child, state))
            }
            "if_statement" => {
                if let Some(condition) = node.child_by_field_name("condition") {
                    self.expression(condition, state);
                    match unwrapped(condition).map(|value| value.kind()) {
                        Some("true") => return self.branch(node, "consequence", state),
                        Some("false") => return self.branch(node, "alternative", state),
                        _ => {}
                    }
                }
                let mut left = state.clone();
                let mut right = state.clone();
                let reaches_left = self.branch(node, "consequence", &mut left);
                let reaches_right = self.branch(node, "alternative", &mut right);
                *state = match (reaches_left, reaches_right) {
                    (true, true) => left.join(&right),
                    (true, false) => left,
                    (false, true) => right,
                    (false, false) => return false,
                };
                true
            }
            "try_statement" | "try_with_resources_statement" => self.try_statement(node, state),
            "for_statement" | "enhanced_for_statement" | "while_statement" | "do_statement" => {
                for name in ["init", "value", "condition"] {
                    if let Some(value) = node.child_by_field_name(name) {
                        self.expression(value, state);
                    }
                }
                let mut iteration = state.clone();
                self.branch(node, "body", &mut iteration);
                *state = std::mem::take(state).join(&iteration);
                true
            }
            "switch_expression" | "switch_statement" => {
                if let Some(condition) = node.child_by_field_name("condition") {
                    self.expression(condition, state);
                }
                if let Some(body) = node.child_by_field_name("body") {
                    let incoming = state.clone();
                    for group in children(body) {
                        let mut branch = incoming.clone();
                        children(group).all(|child| self.statement(child, &mut branch));
                        *state = std::mem::take(state).join(&branch);
                    }
                }
                true
            }
            "return_statement" => {
                self.expression(node, state);
                self.finish(state);
                false
            }
            "throw_statement" => {
                self.expression(node, state);
                false
            }
            "break_statement" | "continue_statement" => false,
            _ => {
                self.expression(node, state);
                true
            }
        }
    }

    fn branch(&mut self, node: Node<'t>, name: &str, state: &mut State<'t>) -> bool {
        node.child_by_field_name(name)
            .is_none_or(|branch| self.statement(branch, state))
    }

    fn try_statement(&mut self, node: Node<'t>, state: &mut State<'t>) -> bool {
        let mut attempt = state.clone();
        if let Some(resources) = node.child_by_field_name("resources") {
            self.expression(resources, &mut attempt);
        }
        let reached = self.branch(node, "body", &mut attempt);
        let mut continuing = reached.then_some(attempt);
        for catch in children(node).filter(|child| child.kind() == "catch_clause") {
            // A caught exception can interrupt a setter before its effect is applied.
            let mut caught = state.clone();
            if self.branch(catch, "body", &mut caught) {
                continuing = Some(match continuing {
                    Some(success) => success.join(&caught),
                    None => caught,
                });
            }
        }
        let reached = continuing.is_some();
        *state = continuing.unwrap_or_else(|| std::mem::take(state));
        let finally_runs = children(node)
            .find(|child| child.kind() == "finally_clause")
            .and_then(|clause| children(clause).find(|child| child.kind() == "block"))
            .is_none_or(|body| self.statement(body, state));
        reached && finally_runs
    }

    fn expression(&mut self, node: Node<'t>, state: &mut State<'t>) -> Option<usize> {
        match node.kind() {
            "class_body" | "lambda_expression" | "method_reference" => None,
            "block" | "switch_expression" | "switch_statement" => {
                self.statement(node, state);
                None
            }
            "identifier" | "field_access" => self
                .binding(node)
                .and_then(|binding| state.bindings.get(&binding).copied()),
            "parenthesized_expression" => self.expression(unwrapped(node)?, state),
            "cast_expression" => self.expression(node.child_by_field_name("value")?, state),
            "variable_declarator" => {
                let value = node
                    .child_by_field_name("value")
                    .and_then(|value| self.expression(value, state));
                if let Some(factory) = value {
                    state.bindings.insert(node.start_byte(), factory);
                }
                value
            }
            "assignment_expression" => {
                let value = self.expression(node.child_by_field_name("right")?, state);
                if let Some(binding) = self.binding(node.child_by_field_name("left")?) {
                    if node
                        .child_by_field_name("operator")
                        .is_some_and(|op| op.kind() == "=")
                    {
                        if let Some(factory) = value {
                            state.bindings.insert(binding, factory);
                        } else {
                            state.bindings.remove(&binding);
                        }
                    }
                }
                value
            }
            "method_invocation" => self.call(node, state),
            _ => {
                for child in children(node) {
                    self.expression(child, state);
                }
                None
            }
        }
    }

    fn binding(&self, receiver: Node<'t>) -> Option<usize> {
        let (binding, _) = match receiver.kind() {
            "identifier" => {
                bindings::visible_declaration(self.java, receiver, self.java.text(receiver))
            }
            "field_access" if self.java.field(receiver, "object") == Some("this") => {
                bindings::declared_field(self.java, receiver, self.java.field(receiver, "field")?)
            }
            _ => None,
        }?;
        Some(binding.start_byte())
    }

    fn call(&mut self, node: Node<'t>, state: &mut State<'t>) -> Option<usize> {
        let method = self.java.field(node, "name")?;
        let receiver = node.child_by_field_name("object");
        let identity = receiver.and_then(|value| self.expression(value, state));
        let arguments: Vec<_> = children(node.child_by_field_name("arguments")?)
            .filter(|value| !value.is_extra())
            .collect();
        let argument_factories: Vec<_> = arguments
            .iter()
            .map(|&argument| self.expression(argument, state))
            .collect();
        if let Some(family) = receiver
            .filter(|receiver| self.binding(*receiver).is_none())
            .and_then(|receiver| Family::classify(self.java, receiver, method))
        {
            let identity = node.start_byte();
            state.factories.insert(
                identity,
                Factory {
                    family,
                    source: node,
                    settings: BTreeMap::new(),
                    processor_created: false,
                },
            );
            return Some(identity);
        }
        let Some(factory) = identity.and_then(|identity| state.factories.get_mut(&identity)) else {
            self.apply_local_setters(node, receiver, method, &argument_factories, state);
            return None;
        };
        if let [key, value] = arguments.as_slice() {
            if let Some((key, value)) = setting(self.java, factory.family, method, *key, *value) {
                factory.settings.insert(key, (value, node));
            } else if matches!(method, "setAttribute" | "setProperty" | "setFeature")
                && literal(self.java, *key).is_none()
                && key.kind() != "field_access"
            {
                // A computed setting name can override earlier restrictions.
                for value in factory.settings.values_mut() {
                    *value = (Value::Unresolved, node);
                }
            }
        }
        if factory.family.creates(method) {
            factory.processor_created = true;
            if !factory.protects() {
                self.report(node, factory, false);
            }
        }
        None
    }

    fn apply_local_setters(
        &self,
        call: Node<'t>,
        receiver: Option<Node<'t>>,
        method: &str,
        arguments: &[Option<usize>],
        state: &mut State<'t>,
    ) {
        if arguments.iter().all(Option::is_none)
            || receiver.is_some_and(|receiver| receiver.kind() != "this")
        {
            return;
        }
        let Some(class) = containing(call, "class_declaration") else {
            return;
        };
        let mut matches = class_members(class)
            .filter(|node| {
                node.kind() == "method_declaration"
                    && self.java.field(*node, "name") == Some(method)
            })
            .filter_map(|candidate| {
                let parameters = candidate.child_by_field_name("parameters")?;
                let parameters: Vec<_> = children(parameters)
                    .filter(|node| !node.is_extra())
                    .collect();
                (parameters.len() == arguments.len()).then_some((candidate, parameters))
            });
        let Some((target, parameters)) = matches.next() else {
            return;
        };
        if matches.next().is_some()
            || !modifiers(target)
                .any(|token| matches!(token.kind(), "private" | "static" | "final"))
        {
            return;
        }
        let Some(body) = target.child_by_field_name("body") else {
            return;
        };
        let updates = children(body)
            .filter(|node| !node.is_extra())
            .map(|statement| self.local_setter(statement, &parameters, arguments, state))
            .collect::<Option<Vec<_>>>();
        if let Some(updates) = updates {
            for (id, key, value, site) in updates {
                if let Some(factory) = state.factories.get_mut(&id) {
                    factory.settings.insert(key, (value, site));
                }
            }
        }
    }

    fn local_setter(
        &self,
        statement: Node<'t>,
        parameters: &[Node<'t>],
        arguments: &[Option<usize>],
        state: &State<'t>,
    ) -> Option<(usize, super::Setting, Value, Node<'t>)> {
        if statement.kind() != "expression_statement" {
            return None;
        }
        let site = children(statement).find(|node| !node.is_extra())?;
        if site.kind() != "method_invocation" {
            return None;
        }
        let receiver = site.child_by_field_name("object")?;
        if receiver.kind() != "identifier" {
            return None;
        }
        let parameter = parameters
            .iter()
            .position(|node| self.java.field(*node, "name") == Some(self.java.text(receiver)))?;
        let id = arguments[parameter]?;
        let factory = state.factories.get(&id)?;
        let ty = parameters[parameter].child_by_field_name("type")?;
        if !self
            .java
            .resolves(self.java.text(ty), factory.family.qualified())
        {
            return None;
        }
        let mut values =
            children(site.child_by_field_name("arguments")?).filter(|node| !node.is_extra());
        let (key, value) = setting(
            self.java,
            factory.family,
            self.java.field(site, "name")?,
            values.next()?,
            values.next()?,
        )?;
        values.next().is_none().then_some((id, key, value, site))
    }

    pub(super) fn finish(&mut self, state: &State<'t>) {
        for factory in state.factories.values() {
            if let Some(site) = factory.explicit_setting() {
                self.report(site, factory, true);
            }
        }
    }

    fn report(&mut self, node: Node<'t>, factory: &Factory<'t>, explicit: bool) {
        let mut evidence = vec![factory.source];
        evidence.extend(factory.settings.values().map(|(_, node)| *node));
        evidence.sort_unstable_by_key(|location| (location.start_byte(), location.end_byte()));
        evidence.dedup();
        let related = evidence
            .into_iter()
            .filter(|site| *site != node)
            .map(|node| self.java.location(node))
            .collect();
        let mut finding = RULE.finding(self.java.location(node), related);
        finding.title = format!(
            "{} creates an XML processor without established external access restrictions",
            factory.family.label()
        );
        if explicit {
            finding.title = format!(
                "{} explicitly allows an XML feature or external access",
                factory.family.label()
            );
        }
        finding
            .meta
            .get_or_insert_with(Default::default)
            .insert("cwe".into(), serde_json::json!(["CWE-611"]));
        self.findings.entry(node.start_byte()).or_insert(finding);
    }
}
