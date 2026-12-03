use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};

use super::{callback_body, children, descendants, text, Node};
use crate::analyzers::framework_checks::web::BindingScopes;

pub(super) struct Bindings<'t, 's> {
    root: Node<'t>,
    source: &'s str,
    scopes: BindingScopes<'t, 's>,
    imports: HashSet<&'s str>,
    writes: HashSet<Node<'t>>,
    stable_options: RefCell<HashMap<Node<'t>, bool>>,
}

impl<'t, 's> Bindings<'t, 's> {
    pub(super) fn new(root: Node<'t>, source: &'s str) -> Self {
        let imports = children(root)
            .filter(|part| part.kind() == "import_statement")
            .flat_map(descendants)
            .filter(|part| part.kind() == "identifier")
            .map(|part| text(part, source))
            .collect();
        let scopes = BindingScopes::new(root, source);
        let writes = descendants(root)
            .filter_map(|node| {
                let written = match node.kind() {
                    "assignment_expression" | "augmented_assignment_expression" => {
                        node.child_by_field_name("left")
                    }
                    "update_expression" => node.child_by_field_name("argument"),
                    _ => None,
                }?;
                (written.kind() == "identifier").then_some(())?;
                scopes.visible_binding(text(written, source), written)
            })
            .collect();
        Self {
            root,
            source,
            scopes,
            imports,
            writes,
            stable_options: RefCell::new(HashMap::new()),
        }
    }

    fn global(&self, node: Node<'t>) -> Option<&'s str> {
        let name = text(node, self.source);
        (node.kind() == "identifier"
            && !self.imports.contains(name)
            && self.scopes.visible(name, node).is_none())
        .then_some(name)
    }

    fn initializer(&self, node: Node<'t>) -> Option<Node<'t>> {
        let binding = self.scopes.visible_binding(text(node, self.source), node)?;
        let declaration = binding.parent()?;
        if declaration.kind() != "variable_declarator"
            || declaration.parent()?.child(0)?.kind() != "const"
        {
            return None;
        }
        let value = declaration.child_by_field_name("value")?;
        (value.end_byte() <= node.start_byte()).then_some(value)
    }

    fn value(&self, node: Node<'t>) -> Node<'t> {
        let mut node = node;
        // Each resolved binding precedes its use. Bound work even for very long alias chains.
        for _ in 0..32 {
            let next = match node.kind() {
                "identifier" => self.initializer(node),
                "parenthesized_expression"
                | "as_expression"
                | "satisfies_expression"
                | "non_null_expression" => parts(node).next(),
                _ => None,
            };
            let Some(next) = next else { break };
            node = next;
        }
        node
    }

    fn target(&self, node: Node<'t>) -> Option<Target<'t>> {
        let value = self.value(node);
        match self.global(value) {
            Some("window" | "self" | "globalThis") => return Some(Target::Window),
            Some("document") => return Some(Target::Document),
            _ => {}
        }
        match value.kind() {
            "member_expression" => {
                let object = self.value(value.child_by_field_name("object")?);
                let property = value.child_by_field_name("property")?;
                match (self.global(object), text(property, self.source)) {
                    (Some("window" | "self" | "globalThis"), "document") => Some(Target::Document),
                    (Some("document"), "body" | "documentElement") if value != node => {
                        Some(Target::Snapshot(value))
                    }
                    _ => None,
                }
            }
            "new_expression" => {
                let constructor = value.child_by_field_name("constructor")?;
                matches!(
                    self.global(constructor)?,
                    "EventTarget" | "MediaSource" | "WebSocket" | "BroadcastChannel"
                )
                .then_some(Target::Fresh(value))
            }
            "call_expression" if value != node => {
                let callee = value.child_by_field_name("function")?;
                let receiver = self.value(callee.child_by_field_name("object")?);
                let method = text(callee.child_by_field_name("property")?, self.source);
                if self.global(receiver) != Some("document") {
                    return None;
                }
                match method {
                    "createElement" | "createElementNS" => Some(Target::Fresh(value)),
                    "querySelector" | "getElementById" => Some(Target::Snapshot(value)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn handler(&self, node: Node<'t>) -> Option<Handler<'t>> {
        let value = self.value(node);
        if matches!(value.kind(), "arrow_function" | "function_expression") {
            return Some(Handler::Function(value));
        }
        if value.kind() == "identifier" {
            let binding = self
                .scopes
                .visible_binding(text(value, self.source), value)?;
            let declaration = binding.parent()?;
            if declaration.kind() == "function_declaration" && !self.writes.contains(&binding) {
                return Some(Handler::Function(declaration));
            }
        }
        if value != node && value.kind() != "identifier" {
            // The same const initializer has one value even if its type is opaque.
            return Some(Handler::Snapshot(value));
        }
        None
    }

    fn string(&self, node: Node<'t>) -> Option<&'s str> {
        let value = self.value(node);
        let raw = text(value, self.source);
        (matches!(value.kind(), "string" | "template_string")
            && value.named_child_count() <= 1
            && !raw.contains(['\\', '$'])
            && !parts(value).any(|part| part.kind() == "template_substitution"))
        .then(|| &raw[1..raw.len() - 1])
    }

    fn capture(&self, options: Option<Node<'t>>, adding: bool) -> Option<bool> {
        let Some(options) = options else {
            return Some(false);
        };
        let value = self.value(options);
        match value.kind() {
            "true" => return Some(true),
            "false" | "null" => return Some(false),
            "identifier" if self.global(value) == Some("undefined") => return Some(false),
            "object"
                if value.start_byte() >= options.start_byte() || self.options_stable(value) => {}
            _ => return None,
        }
        let mut capture = false;
        for property in parts(value) {
            let key = match property.kind() {
                "pair" => property.child_by_field_name("key")?,
                "shorthand_property_identifier" => property,
                _ => return None,
            };
            if !matches!(
                key.kind(),
                "property_identifier" | "shorthand_property_identifier" | "string"
            ) {
                return None;
            }
            let key = text(key, self.source).trim_matches(['\'', '"']);
            if key.contains('\\') || key == "__proto__" || (adding && key == "signal") {
                return None;
            }
            if key == "capture" {
                capture = match self.value(property.child_by_field_name("value")?).kind() {
                    "true" => true,
                    "false" => false,
                    _ => return None,
                };
            }
        }
        Some(capture)
    }

    fn options_stable(&self, object: Node<'t>) -> bool {
        if let Some(stable) = self.stable_options.borrow().get(&object) {
            return *stable;
        }
        // Only const aliases and uses as listener options preserve this object's value.
        let stable = descendants(self.root)
            .filter(|node| node.kind() == "identifier" && self.value(*node) == object)
            .all(|reference| {
                let mut value = reference;
                while let Some(parent) = value.parent() {
                    if unwrap_expression(parent) != reference {
                        break;
                    }
                    value = parent;
                }
                let Some(owner) = value.parent() else {
                    return false;
                };
                if owner.kind() == "variable_declarator" {
                    return owner.child_by_field_name("value") == Some(value)
                        && owner
                            .parent()
                            .and_then(|decl| decl.child(0))
                            .is_some_and(|kind| kind.kind() == "const");
                }
                if owner.kind() != "arguments" || parts(owner).nth(2) != Some(value) {
                    return false;
                }
                owner
                    .parent()
                    .and_then(|call| call.child_by_field_name("function"))
                    .is_some_and(|callee| {
                        listener_method(callee, self).is_some()
                            && callee
                                .child_by_field_name("object")
                                .and_then(|target| self.target(target))
                                .is_some()
                    })
            });
        self.stable_options.borrow_mut().insert(object, stable);
        stable
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Target<'t> {
    Window,
    Document,
    Fresh(Node<'t>),
    Snapshot(Node<'t>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Handler<'t> {
    Function(Node<'t>),
    Snapshot(Node<'t>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Listener<'t, 's> {
    target: Option<Target<'t>>,
    event: Option<&'s str>,
    handler: Option<Handler<'t>>,
    capture: Option<bool>,
}

impl Listener<'_, '_> {
    // None is an unproven comparison. Only a proven mismatch rules out removal.
    fn compare(self, other: Self) -> [Option<bool>; 4] {
        let target = match (self.target, other.target) {
            (Some(a), Some(b)) if a == b => Some(true),
            (Some(Target::Snapshot(_)), _) | (_, Some(Target::Snapshot(_))) => None,
            (Some(_), Some(_)) => Some(false),
            _ => None,
        };
        let handler = match (self.handler, other.handler) {
            (Some(a), Some(b)) if a == b => Some(true),
            (Some(Handler::Function(_)), Some(Handler::Function(_))) => Some(false),
            _ => None,
        };
        [
            target,
            self.event.zip(other.event).map(|(a, b)| a == b),
            handler,
            self.capture.zip(other.capture).map(|(a, b)| a == b),
        ]
    }
}

#[derive(Clone)]
struct Registration<'t, 's> {
    key: Listener<'t, 's>,
    call: Node<'t>,
    mismatch: Option<Node<'t>>,
}

#[derive(Clone, Copy)]
enum Phase {
    Setup,
    Cleanup,
}

#[derive(Clone, Default)]
struct State<'t, 's> {
    active: Vec<Registration<'t, 's>>,
    guards: HashMap<Node<'t>, bool>,
}

type Findings<'t> = BTreeMap<usize, (Node<'t>, Option<Node<'t>>)>;

pub(super) fn findings<'t>(
    body: Node<'t>,
    bindings: &Bindings<'t, '_>,
) -> Vec<(Node<'t>, Option<Node<'t>>)> {
    let mut check = Check {
        bindings,
        missing: BTreeMap::new(),
        budget: 512,
    };
    let Some(exits) = check.body(body, State::default(), Phase::Setup) else {
        return Vec::new();
    };
    for state in exits {
        check.record(state);
    }
    check.missing.into_values().collect()
}

struct Check<'a, 't, 's> {
    bindings: &'a Bindings<'t, 's>,
    missing: Findings<'t>,
    budget: usize,
}

impl<'t, 's> Check<'_, 't, 's> {
    fn body(
        &mut self,
        body: Node<'t>,
        state: State<'t, 's>,
        phase: Phase,
    ) -> Option<Vec<State<'t, 's>>> {
        if body.kind() != "statement_block" {
            let mut state = state;
            self.expression(body, &mut state, phase)?;
            return Some(vec![state]);
        }
        let mut states = vec![state];
        for statement in parts(body) {
            let mut next = Vec::new();
            for state in states {
                next.extend(self.statement(statement, state, phase)?);
            }
            states = next;
        }
        Some(states)
    }

    fn statement(
        &mut self,
        node: Node<'t>,
        mut state: State<'t, 's>,
        phase: Phase,
    ) -> Option<Vec<State<'t, 's>>> {
        self.budget = self.budget.checked_sub(1)?;
        match node.kind() {
            "statement_block" => return self.body(node, state, phase),
            "if_statement" => {
                return self.branch(node, state, phase);
            }
            "return_statement" => {
                let value = parts(node).next().map(|value| self.bindings.value(value));
                match phase {
                    Phase::Setup if state.active.is_empty() => {}
                    Phase::Setup => match value {
                        Some(value) if callback_body(value).is_some() => {
                            for exit in self.body(callback_body(value)?, state, Phase::Cleanup)? {
                                self.record(exit);
                            }
                        }
                        None => self.record(state),
                        Some(value)
                            if value.kind() == "null"
                                || self.bindings.global(value) == Some("undefined") =>
                        {
                            self.record(state)
                        }
                        Some(_) => return None,
                    },
                    Phase::Cleanup => {
                        if let Some(value) = parts(node).next() {
                            self.expression(value, &mut state, phase)?;
                        }
                        self.record(state);
                    }
                }
                return Some(Vec::new());
            }
            "expression_statement" => self.expression(parts(node).next()?, &mut state, phase)?,
            "lexical_declaration" | "variable_declaration" => {
                for initializer in parts(node).filter_map(|part| part.child_by_field_name("value"))
                {
                    self.expression(initializer, &mut state, phase)?;
                }
            }
            "function_declaration" | "empty_statement" => {}
            _ => return None,
        }
        Some(vec![state])
    }

    fn branch(
        &mut self,
        node: Node<'t>,
        state: State<'t, 's>,
        phase: Phase,
    ) -> Option<Vec<State<'t, 's>>> {
        let condition = unwrap_expression(node.child_by_field_name("condition")?);
        let value = self.bindings.value(condition);
        let guard = (condition.kind() == "identifier"
            && self.bindings.initializer(condition).is_some())
        .then_some(value);
        let known = match value.kind() {
            "true" => Some(true),
            "false" => Some(false),
            _ => guard.and_then(|key| state.guards.get(&key).copied()),
        };
        let mut exits = Vec::new();
        for (taken, path) in [
            (true, Some(node.child_by_field_name("consequence")?)),
            (
                false,
                node.child_by_field_name("alternative")
                    .and_then(|other| parts(other).next()),
            ),
        ] {
            if known.is_some_and(|known| known != taken) {
                continue;
            }
            let mut state = state.clone();
            if let Some(key) = guard {
                state.guards.insert(key, taken);
            }
            if let Some(path) = path {
                exits.extend(self.statement(path, state, phase)?);
            } else {
                exits.push(state);
            }
        }
        Some(exits)
    }

    fn record(&mut self, state: State<'t, 's>) {
        for entry in state.active {
            let found = self
                .missing
                .entry(entry.call.start_byte())
                .or_insert((entry.call, None));
            found.1 = found.1.or(entry.mismatch);
        }
    }

    fn expression(
        &mut self,
        node: Node<'t>,
        state: &mut State<'t, 's>,
        phase: Phase,
    ) -> Option<()> {
        let node = unwrap_expression(node);
        if matches!(node.kind(), "arrow_function" | "function_expression") {
            return Some(());
        }
        if node.kind() != "call_expression" {
            // Skip effects whose registration or removal is hidden inside an expression.
            return (!descendants(node).any(|part| {
                matches!(
                    text(part, self.bindings.source),
                    "addEventListener" | "removeEventListener"
                )
            }))
            .then_some(());
        }
        let callee = node.child_by_field_name("function")?;
        let arguments = node.child_by_field_name("arguments")?;
        let Some(adding) = listener_method(callee, self.bindings) else {
            // An opaque cleanup helper may remove the listener directly.
            if !state.active.is_empty()
                && matches!(phase, Phase::Cleanup)
                && callee.kind() == "identifier"
                && !matches!(
                    self.bindings.global(callee),
                    Some("clearTimeout" | "clearInterval" | "cancelAnimationFrame")
                )
            {
                return None;
            }
            return Some(());
        };
        let target = if callee.kind() == "identifier" {
            Some(Target::Window)
        } else {
            callee
                .child_by_field_name("object")
                .and_then(|object| self.bindings.target(object))
        };
        let mut args = parts(arguments);
        let event = args.next().and_then(|event| self.bindings.string(event));
        let Some(handler_node) = args.next() else {
            return Some(());
        };
        let handler = self.bindings.handler(handler_node);
        let capture = self.bindings.capture(args.next(), adding);
        let key = Listener {
            target,
            event,
            handler,
            capture,
        };
        if adding {
            if matches!(phase, Phase::Setup)
                && target.is_some()
                && event.is_some()
                && capture.is_some()
                && self.bindings.value(handler_node).kind() != "null"
                && self.bindings.global(self.bindings.value(handler_node)) != Some("undefined")
                && !state
                    .active
                    .iter()
                    .any(|entry| entry.key.compare(key) == [Some(true); 4])
            {
                state.active.push(Registration {
                    key,
                    call: node,
                    mismatch: None,
                });
            }
        } else {
            state.active.retain_mut(|entry| {
                let comparisons = entry.key.compare(key);
                let different = comparisons
                    .iter()
                    .filter(|&&axis| axis == Some(false))
                    .count();
                if different == 1
                    && comparisons
                        .iter()
                        .filter(|&&axis| axis == Some(true))
                        .count()
                        >= 2
                {
                    entry.mismatch = Some(node);
                }
                different != 0
            });
        }
        Some(())
    }
}

fn listener_method<'t>(callee: Node<'t>, bindings: &Bindings<'t, '_>) -> Option<bool> {
    let method = callee
        .child_by_field_name("property")
        .filter(|property| property.kind() == "property_identifier")
        .map(|property| text(property, bindings.source))
        .or_else(|| bindings.global(callee))?;
    match method {
        "addEventListener" => Some(true),
        "removeEventListener" => Some(false),
        _ => None,
    }
}

fn parts(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|part| part.kind() != "comment")
}

fn unwrap_expression(mut node: Node<'_>) -> Node<'_> {
    while matches!(
        node.kind(),
        "parenthesized_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
    ) {
        let Some(inner) = parts(node).next() else {
            break;
        };
        node = inner;
    }
    node
}
