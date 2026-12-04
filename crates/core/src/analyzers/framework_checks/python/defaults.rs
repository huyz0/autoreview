use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use super::arguments::static_value;
use super::bindings::Bindings;
use super::{children, descendants, location, text, unparenthesized, AgentFinding, Rule};

pub(super) const MUTATED_DEFAULT: Rule = Rule {
    id: "python-mutates-mutable-default",
    category: "correctness",
    subcategories: &["correctness.shared-state"],
    title: "Python mutates a shared default argument",
    message: "Calls that omit this parameter share the same object. Create a new container inside the function when the argument is omitted, or copy it before mutation.",
    reference: "https://docs.python.org/3/reference/compound_stmts.html#function-definitions",
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Container {
    List,
    Dict,
    Set,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Origin<'tree> {
    default: Node<'tree>,
    container: Container,
}

type Origins<'source, 'tree> = HashMap<&'source str, Origin<'tree>>;

pub(super) fn inspect<'tree>(
    path: &str,
    source: &str,
    function: Node<'tree>,
    bindings: &Bindings<'_, 'tree>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(parameters) = function.child_by_field_name("parameters") else {
        return;
    };
    let Some(body) = function.child_by_field_name("body") else {
        return;
    };
    let redirected = bindings.redirected_names(body);
    let mut origins = children(parameters)
        .filter_map(|parameter| {
            let name = parameter.child_by_field_name("name")?;
            let default = parameter.child_by_field_name("value")?;
            let name = text(name, source);
            if name.is_empty()
                || !name.is_ascii()
                || redirected.is_some_and(|names| names.contains(name))
            {
                return None;
            }
            Some((
                name,
                Origin {
                    default,
                    container: container(default, bindings)?,
                },
            ))
        })
        .collect::<Origins<'_, '_>>();
    if !origins.is_empty() {
        Tracker {
            path,
            source,
            redirected,
            findings,
        }
        .scan(body, &mut origins);
    }
}

pub(super) fn is_mutable_container<'tree>(
    value: Node<'tree>,
    bindings: &Bindings<'_, 'tree>,
) -> bool {
    container(value, bindings).is_some()
}

fn container<'tree>(value: Node<'tree>, bindings: &Bindings<'_, 'tree>) -> Option<Container> {
    let (value, origins) = static_value(bindings, value);
    // A local default can intentionally retain a fresh outer invocation's state.
    if !origins.iter().all(|declaration| {
        declaration.parent().is_some_and(|parent| {
            parent.kind() == "module"
                || (parent.kind() == "expression_statement"
                    && parent
                        .parent()
                        .is_some_and(|scope| scope.kind() == "module"))
        })
    }) {
        return None;
    }
    match value.kind() {
        "list" | "list_comprehension" => Some(Container::List),
        "dictionary" | "dictionary_comprehension" => Some(Container::Dict),
        "set" | "set_comprehension" => Some(Container::Set),
        "call" => {
            let target = bindings.resolve_aliases(value.child_by_field_name("function")?)?;
            match target.name.as_str() {
                "list" | "builtins.list" => Some(Container::List),
                "dict" | "builtins.dict" => Some(Container::Dict),
                "set" | "builtins.set" => Some(Container::Set),
                _ => None,
            }
        }
        _ => None,
    }
}

struct Tracker<'source, 'out> {
    path: &'source str,
    source: &'source str,
    redirected: Option<&'out HashSet<&'source str>>,
    findings: &'out mut Vec<AgentFinding>,
}

impl<'source> Tracker<'source, '_> {
    fn scan<'tree>(&mut self, node: Node<'tree>, origins: &mut Origins<'source, 'tree>) -> bool {
        match node.kind() {
            "return_statement" | "raise_statement" | "break_statement" | "continue_statement" => {
                self.scan_children(node, origins);
                false
            }
            "if_statement" => self.conditional(node, origins),
            "conditional_expression" => {
                let mut parts = children(node).filter(|child| !child.is_extra());
                if let (Some(taken), Some(condition), Some(alternate)) =
                    (parts.next(), parts.next(), parts.next())
                {
                    self.scan(condition, origins);
                    match literal_truth(condition) {
                        Some(true) => {
                            self.scan(taken, origins);
                        }
                        Some(false) => {
                            self.scan(alternate, origins);
                        }
                        None => {
                            let mut other = origins.clone();
                            self.scan(taken, origins);
                            self.scan(alternate, &mut other);
                            retain_common(origins, &other);
                        }
                    }
                }
                true
            }
            "boolean_operator" => {
                if let (Some(left), Some(op), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("operator"),
                    node.child_by_field_name("right"),
                ) {
                    self.scan(left, origins);
                    let evaluate_right =
                        literal_truth(left).map(|truth| truth == (op.kind() == "and"));
                    if evaluate_right == Some(true) {
                        self.scan(right, origins);
                    } else if evaluate_right.is_none() {
                        let mut other = origins.clone();
                        self.scan(right, &mut other);
                        retain_common(origins, &other);
                    }
                }
                true
            }
            "for_statement" | "while_statement" | "try_statement" | "match_statement" => {
                self.compound(node, origins);
                true
            }
            "assignment" | "augmented_assignment" | "named_expression" => {
                self.assignment(node, origins);
                true
            }
            "delete_statement" => {
                for target in children(node) {
                    self.assign_target(target, None, origins);
                }
                true
            }
            "call" => {
                let mutation = self.method_mutation(node, origins);
                self.scan_children(node, origins);
                if let Some(origin) = mutation {
                    self.report(node, origin);
                }
                true
            }
            "function_definition"
            | "class_definition"
            | "decorated_definition"
            | "import_statement"
            | "import_from_statement"
            | "type_alias_statement"
            | "case_pattern" => {
                self.forget_bindings_at(node, origins);
                true
            }
            "as_pattern" | "except_clause" => {
                let alias = node.child_by_field_name("alias");
                for child in children(node).filter(|child| Some(*child) != alias) {
                    if child.kind() == "block" {
                        self.forget_bindings_at(node, origins);
                    }
                    self.scan(child, origins);
                }
                self.forget_bindings_at(node, origins);
                true
            }
            "lambda" | "generator_expression" => true,
            "list_comprehension" | "dictionary_comprehension" | "set_comprehension" => {
                // Comprehension targets shadow locally. Assignment expressions
                // can still rebind names in the surrounding function.
                self.forget_rebindings(node, origins);
                true
            }
            _ => self.scan_children(node, origins),
        }
    }

    fn scan_children<'tree>(
        &mut self,
        node: Node<'tree>,
        origins: &mut Origins<'source, 'tree>,
    ) -> bool {
        for child in children(node) {
            if !self.scan(child, origins) {
                return false;
            }
        }
        true
    }

    fn conditional<'tree>(
        &mut self,
        node: Node<'tree>,
        origins: &mut Origins<'source, 'tree>,
    ) -> bool {
        let mut reachable = true;
        let mut exits = Vec::new();
        let mut fallthrough = origins.clone();
        let mut cursor = node.walk();
        for branch in
            std::iter::once(node).chain(node.children_by_field_name("alternative", &mut cursor))
        {
            if !reachable {
                break;
            }
            let condition = branch.child_by_field_name("condition");
            if let Some(condition) = condition {
                self.scan(condition, &mut fallthrough);
            }
            let constant = condition.and_then(literal_truth);
            if constant != Some(false) {
                let mut taken = fallthrough.clone();
                if let Some(body) = branch
                    .child_by_field_name("consequence")
                    .or_else(|| branch.child_by_field_name("body"))
                {
                    if self.scan(body, &mut taken) {
                        exits.push(taken);
                    }
                }
            }
            reachable = condition.is_some() && constant != Some(true);
        }
        if reachable {
            exits.push(fallthrough);
        }
        let mut exits = exits.into_iter();
        let Some(mut common) = exits.next() else {
            return false;
        };
        for exit in exits {
            retain_common(&mut common, &exit);
        }
        *origins = common;
        true
    }

    fn compound<'tree>(&mut self, node: Node<'tree>, origins: &mut Origins<'source, 'tree>) {
        if node.kind() == "match_statement" {
            let mut cursor = node.walk();
            for subject in node.children_by_field_name("subject", &mut cursor) {
                self.scan(subject, origins);
            }
            self.forget_rebindings(node, origins);
            if let Some(body) = node.child_by_field_name("body") {
                for branch in children(body) {
                    self.scan(branch, &mut origins.clone());
                }
            }
            return;
        }
        let mut stable = origins.clone();
        self.forget_rebindings(node, &mut stable);
        let first_suite = node.child_by_field_name("body");
        if let Some(suite) = first_suite {
            let mut first = origins.clone();
            if node.kind() == "for_statement" {
                if let Some(iterable) = node.child_by_field_name("right") {
                    self.scan(iterable, &mut first);
                }
                if let Some(target) = node.child_by_field_name("left") {
                    self.forget_target(target, &mut first);
                }
            } else if let Some(condition) = node.child_by_field_name("condition") {
                self.scan(condition, &mut first);
            }
            if node
                .child_by_field_name("condition")
                .and_then(literal_truth)
                != Some(false)
            {
                self.scan(suite, &mut first);
            }
        }
        for branch in children(node).filter(|child| {
            Some(*child) != first_suite
                && matches!(
                    child.kind(),
                    "except_clause" | "else_clause" | "finally_clause"
                )
        }) {
            self.scan(branch, &mut stable.clone());
        }
        *origins = stable;
    }

    fn assignment<'tree>(&mut self, node: Node<'tree>, origins: &mut Origins<'source, 'tree>) {
        let Some(target) = node
            .child_by_field_name("left")
            .or_else(|| node.child_by_field_name("name"))
        else {
            return;
        };
        let right = node
            .child_by_field_name("right")
            .or_else(|| node.child_by_field_name("value"));
        if let Some(right) = right {
            self.scan(right, origins);
        }
        if node.kind() == "augmented_assignment" {
            if let Some(origin) = self.origin(target, origins) {
                let operator = node
                    .child_by_field_name("operator")
                    .map(|node| text(node, self.source));
                let mutates = matches!(
                    (origin.container, operator),
                    (Container::List, Some("+=" | "*="))
                        | (Container::Dict, Some("|="))
                        | (Container::Set, Some("|=" | "&=" | "^=" | "-="))
                );
                if mutates {
                    self.report(node, origin);
                    return;
                }
            }
        }
        // A bare annotation on a name does not assign a new value.
        if right.is_some() {
            let alias = right.and_then(|right| self.origin(right, origins));
            self.assign_target(target, alias, origins);
        }
    }

    fn assign_target<'tree>(
        &mut self,
        target: Node<'tree>,
        alias: Option<Origin<'tree>>,
        origins: &mut Origins<'source, 'tree>,
    ) {
        let target = unparenthesized(target);
        if target.kind() == "subscript" {
            if let Some(origin) = target
                .child_by_field_name("value")
                .and_then(|receiver| self.origin(receiver, origins))
            {
                if matches!(origin.container, Container::List | Container::Dict) {
                    self.report(target, origin);
                }
            }
        } else if target.kind() == "identifier" {
            let name = text(target, self.source);
            if !name.is_ascii() {
                origins.clear();
            } else if let Some(alias) =
                alias.filter(|_| !self.redirected.is_some_and(|names| names.contains(name)))
            {
                origins.insert(name, alias);
            } else {
                origins.remove(name);
            }
        } else {
            self.forget_target(target, origins);
        }
    }

    fn method_mutation<'tree>(
        &self,
        call: Node<'tree>,
        origins: &Origins<'source, 'tree>,
    ) -> Option<Origin<'tree>> {
        let method = unparenthesized(call.child_by_field_name("function")?);
        if method.kind() != "attribute" {
            return None;
        }
        let name = text(method.child_by_field_name("attribute")?, self.source);
        let origin = self.origin(method.child_by_field_name("object")?, origins)?;
        let mutates = match origin.container {
            Container::List => matches!(
                name,
                "append"
                    | "clear"
                    | "extend"
                    | "insert"
                    | "pop"
                    | "remove"
                    | "reverse"
                    | "sort"
                    | "__setitem__"
                    | "__delitem__"
            ),
            Container::Dict => matches!(
                name,
                "clear"
                    | "pop"
                    | "popitem"
                    | "setdefault"
                    | "update"
                    | "__setitem__"
                    | "__delitem__"
            ),
            Container::Set => matches!(
                name,
                "add"
                    | "clear"
                    | "discard"
                    | "pop"
                    | "remove"
                    | "update"
                    | "difference_update"
                    | "intersection_update"
                    | "symmetric_difference_update"
            ),
        };
        mutates.then_some(origin)
    }

    fn origin<'tree>(
        &self,
        expression: Node<'tree>,
        origins: &Origins<'source, 'tree>,
    ) -> Option<Origin<'tree>> {
        let expression = unparenthesized(expression);
        (expression.kind() == "identifier")
            .then(|| origins.get(text(expression, self.source)).copied())
            .flatten()
    }

    fn report(&mut self, mutation: Node<'_>, origin: Origin<'_>) {
        self.findings.push(MUTATED_DEFAULT.finding(
            location(self.path, mutation, self.source),
            vec![location(self.path, origin.default, self.source)],
        ));
    }

    fn forget_rebindings<'tree>(&self, root: Node<'tree>, origins: &mut Origins<'source, 'tree>) {
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            self.forget_bindings_at(node, origins);
            if !matches!(
                node.kind(),
                "function_definition" | "decorated_definition" | "class_definition" | "lambda"
            ) {
                pending.extend(children(node));
            }
        }
    }

    fn forget_bindings_at<'tree>(&self, node: Node<'tree>, origins: &mut Origins<'source, 'tree>) {
        let field = match node.kind() {
            "assignment" | "augmented_assignment" | "for_statement" | "type_alias_statement" => {
                "left"
            }
            "function_definition" | "class_definition" | "named_expression" => "name",
            "as_pattern" | "except_clause" => "alias",
            "decorated_definition" => {
                if let Some(definition) = node.child_by_field_name("definition") {
                    self.forget_bindings_at(definition, origins);
                }
                return;
            }
            "case_pattern" | "import_statement" | "import_from_statement" => {
                for name in descendants(node).filter(|child| child.kind() == "identifier") {
                    self.forget_target(name, origins);
                }
                return;
            }
            "delete_statement" => {
                for target in children(node) {
                    self.forget_target(target, origins);
                }
                return;
            }
            _ => return,
        };
        if let Some(target) = node.child_by_field_name(field) {
            self.forget_target(target, origins);
        }
    }

    fn forget_target<'tree>(&self, target: Node<'tree>, origins: &mut Origins<'source, 'tree>) {
        match target.kind() {
            "identifier" => {
                let name = text(target, self.source);
                if name.is_ascii() {
                    origins.remove(name);
                } else {
                    origins.clear();
                }
            }
            "tuple"
            | "list"
            | "pattern_list"
            | "tuple_pattern"
            | "list_pattern"
            | "as_pattern_target"
            | "list_splat_pattern"
            | "parenthesized_expression" => {
                for part in children(target) {
                    self.forget_target(part, origins);
                }
            }
            _ => {}
        }
    }
}

fn literal_truth(node: Node<'_>) -> Option<bool> {
    let node = unparenthesized(node);
    match node.kind() {
        "true" => Some(true),
        "false" | "none" => Some(false),
        "not_operator" => literal_truth(node.child_by_field_name("argument")?).map(|value| !value),
        _ => None,
    }
}

fn retain_common<'source, 'tree>(
    origins: &mut Origins<'source, 'tree>,
    other: &Origins<'source, 'tree>,
) {
    origins.retain(|name, origin| other.get(name) == Some(origin));
}
