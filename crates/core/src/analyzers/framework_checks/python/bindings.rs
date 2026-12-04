use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use super::conditions::in_unreachable_suite;
use super::{children, descendants, text, unparenthesized};

pub(super) struct Target<'tree> {
    pub name: String,
    pub import: Option<Node<'tree>>,
}

enum Binding<'tree> {
    Function(Node<'tree>),
    RouteCandidate(Node<'tree>),
    Class(Node<'tree>),
    Parameter,
    Import {
        name: String,
        statement: Node<'tree>,
        conditional_suite: Option<Node<'tree>>,
    },
    Value {
        expression: Node<'tree>,
        extent: Node<'tree>,
        declaration: Node<'tree>,
    },
    Ambiguous,
}

enum Lookup<'a, 'tree> {
    Bound(&'a Binding<'tree>),
    Unbound,
    Ambiguous,
}

#[derive(Default)]
struct Names<'source, 'tree> {
    bindings: HashMap<&'source str, Binding<'tree>>,
    member_writes: HashMap<&'source str, Vec<Node<'tree>>>,
    redirected: HashSet<&'source str>,
    opaque: bool,
}

pub(super) struct Bindings<'source, 'tree> {
    source: &'source str,
    scopes: HashMap<usize, Names<'source, 'tree>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Scope<'tree> {
    Module,
    Function(Node<'tree>),
    Lambda,
    Class,
    Comprehension,
    Generator,
}

// A definition's parameters, defaults and decorators are parsed outside its
// body. Walking via the body edge keeps evaluation in the enclosing scope.
pub(super) fn scopes(node: Node<'_>) -> impl Iterator<Item = (Node<'_>, Scope<'_>)> {
    let mut child = node;
    std::iter::from_fn(move || loop {
        let parent = child.parent()?;
        let previous = child;
        child = parent;
        let scope = match parent.kind() {
            "module" => Some((parent, Scope::Module)),
            "list_comprehension" | "set_comprehension" | "dictionary_comprehension" => {
                Some((parent, Scope::Comprehension))
            }
            "generator_expression" => Some((parent, Scope::Generator)),
            "function_definition" | "lambda" | "class_definition"
                if parent.child_by_field_name("body") == Some(previous) =>
            {
                let scope = match parent.kind() {
                    "function_definition" => Scope::Function(parent),
                    "lambda" => Scope::Lambda,
                    _ => Scope::Class,
                };
                Some((previous, scope))
            }
            _ => None,
        };
        if scope.is_some() {
            return scope;
        }
    })
}

impl<'source, 'tree> Bindings<'source, 'tree> {
    pub(super) fn new(module: Node<'tree>, source: &'source str) -> Self {
        let mut bindings = Self {
            source,
            scopes: HashMap::new(),
        };
        for node in descendants(module) {
            bindings.index(node);
        }
        bindings
    }

    pub(super) fn resolve(&self, expression: Node<'tree>) -> Option<Target<'tree>> {
        self.resolve_name(expression, false, false, |_| false)
    }

    pub(super) fn resolve_aliases(&self, expression: Node<'tree>) -> Option<Target<'tree>> {
        self.resolve_aliases_with_member_writes(expression, |_| false)
    }

    pub(super) fn resolve_aliases_with_member_writes(
        &self,
        expression: Node<'tree>,
        permits: impl Fn(Node<'tree>) -> bool + Copy,
    ) -> Option<Target<'tree>> {
        self.resolve_name(expression, false, true, permits)
    }

    pub(super) fn imported_target(&self, expression: Node<'tree>) -> Option<Target<'tree>> {
        self.resolve_name(expression, true, false, |_| false)
            .filter(|target| target.import.is_some())
    }

    fn resolve_name(
        &self,
        expression: Node<'tree>,
        relative_imports: bool,
        follow_aliases: bool,
        permits: impl Fn(Node<'tree>) -> bool + Copy,
    ) -> Option<Target<'tree>> {
        let mut part = unparenthesized(expression);
        let mut attributes = Vec::new();
        loop {
            if part.kind() == "attribute" {
                attributes.push(text(part.child_by_field_name("attribute")?, self.source));
                part = unparenthesized(part.child_by_field_name("object")?);
                continue;
            }
            if follow_aliases {
                if let Some((initializer, _)) =
                    self.stable_value_with_member_writes(part, true, permits)
                {
                    part = initializer;
                    continue;
                }
            }
            break;
        }
        if part.kind() != "identifier" {
            return None;
        }
        match self.lookup_with_member_writes(part, permits) {
            Lookup::Bound(Binding::Import {
                name,
                statement,
                conditional_suite,
            }) if statement.end_byte() <= part.start_byte()
                && conditional_suite.is_none_or(|suite| {
                    scopes(part).next() == scopes(*statement).next()
                        && std::iter::successors(part.parent(), |node| node.parent())
                            .find(|node| node.kind() == "block")
                            == Some(suite)
                })
                && (relative_imports || !name.starts_with('.')) =>
            {
                let mut name = name.clone();
                for attribute in attributes.into_iter().rev() {
                    name.push('.');
                    name.push_str(attribute);
                }
                Some(Target {
                    name,
                    import: Some(*statement),
                })
            }
            // Callers can match the handful of unqualified built-ins they know.
            Lookup::Unbound if attributes.is_empty() => Some(Target {
                name: text(part, self.source).into(),
                import: None,
            }),
            _ => None,
        }
    }

    pub(super) fn call_origin(
        &self,
        expression: Node<'tree>,
    ) -> Option<(Node<'tree>, Vec<Node<'tree>>)> {
        self.call_origin_in_scope(expression, false)
    }

    pub(super) fn call_origin_in_scope(
        &self,
        expression: Node<'tree>,
        allow_module: bool,
    ) -> Option<(Node<'tree>, Vec<Node<'tree>>)> {
        let mut current = unparenthesized(expression);
        let mut declarations = Vec::new();
        while current.kind() != "call" {
            let (initializer, declaration) = self.stable_value(current, allow_module)?;
            declarations.push(declaration);
            current = initializer;
        }
        Some((current, declarations))
    }

    pub(super) fn is_module_function(&self, function: Node<'tree>) -> bool {
        function.child_by_field_name("name").is_some_and(|name|
            matches!(self.lookup(name), Lookup::Bound(Binding::Function(binding)) if *binding == function)
        )
    }

    pub(super) fn class_definition(&self, name: Node<'tree>) -> Option<Node<'tree>> {
        match self.lookup(name) {
            Lookup::Bound(Binding::Class(class)) if class.end_byte() <= name.start_byte() => {
                Some(*class)
            }
            _ => None,
        }
    }

    pub(super) fn exported_class(&self, module: Node<'tree>, name: &str) -> Option<Node<'tree>> {
        let names = self.scopes.get(&module.id())?;
        if names.opaque || names.member_writes.contains_key(name) {
            return None;
        }
        match names.bindings.get(name)? {
            Binding::Class(class) => Some(*class),
            _ => None,
        }
    }

    pub(super) fn has_alias_member_write(&self, value: Node<'tree>) -> bool {
        let Some(root) = self.alias_root(value) else {
            return false;
        };
        self.scopes.values().any(|names| {
            names.member_writes.keys().any(|name| {
                let Some(Binding::Value { expression, .. }) = names.bindings.get(name) else {
                    return false;
                };
                self.alias_root(*expression)
                    .is_some_and(|binding| std::ptr::eq(binding, root))
            })
        })
    }

    fn alias_root(&self, value: Node<'tree>) -> Option<&Binding<'tree>> {
        let mut current = unparenthesized(value);
        loop {
            if current.kind() == "attribute" {
                current = unparenthesized(current.child_by_field_name("object")?);
                continue;
            }
            if current.kind() != "identifier" {
                return None;
            }
            if let Some((value, _)) = self.stable_value_with_member_writes(current, true, |_| true)
            {
                current = value;
                continue;
            }
            return match self.lookup_with_member_writes(current, |_| true) {
                Lookup::Bound(binding) => Some(binding),
                _ => None,
            };
        }
    }

    pub(super) fn writes_through_object_alias(
        &self,
        object: Node<'tree>,
        matches_write: impl Fn(Node<'tree>) -> bool,
    ) -> bool {
        let Some(binding) = self.object_binding(object) else {
            return false;
        };
        self.scopes.values().any(|names| {
            names.member_writes.iter().any(|(alias, writes)| {
                let Some(Binding::Value { expression, .. }) = names.bindings.get(alias) else {
                    return false;
                };
                self.object_binding(*expression)
                    .is_some_and(|root| std::ptr::eq(root, binding))
                    && writes.iter().copied().any(&matches_write)
            })
        })
    }

    fn object_binding(&self, mut site: Node<'tree>) -> Option<&Binding<'tree>> {
        while site.kind() == "identifier" {
            let Lookup::Bound(binding) = self.lookup_with_member_writes(site, |_| true) else {
                return None;
            };
            if let Some((alias, _)) = self.stable_value_with_member_writes(site, true, |_| true) {
                if alias.kind() == "identifier" {
                    site = alias;
                    continue;
                }
            }
            return Some(binding);
        }
        None
    }

    pub(super) fn exported_import(&self, module: Node<'tree>, name: &str) -> Option<String> {
        let names = self.scopes.get(&module.id())?;
        if names.opaque || names.member_writes.contains_key(name) {
            return None;
        }
        match names.bindings.get(name)? {
            Binding::Import {
                name,
                conditional_suite: None,
                ..
            } => Some(name.clone()),
            _ => None,
        }
    }

    pub(super) fn proves_module_function(&self, use_site: Node<'tree>) -> bool {
        self.module_function(use_site).is_some()
    }

    pub(super) fn module_function(&self, use_site: Node<'tree>) -> Option<Node<'tree>> {
        if use_site.kind() != "identifier" {
            return None;
        }
        match self.lookup(use_site) {
            Lookup::Bound(Binding::Function(function))
                if function.end_byte() <= use_site.start_byte() =>
            {
                Some(*function)
            }
            _ => None,
        }
    }

    pub(super) fn lexical_function(&self, site: Node<'tree>) -> Result<Option<Node<'tree>>, ()> {
        match self.lookup(site) {
            Lookup::Bound(Binding::Function(function) | Binding::RouteCandidate(function)) => {
                Ok(Some(*function))
            }
            Lookup::Ambiguous | Lookup::Bound(Binding::Ambiguous) => Err(()),
            _ => Ok(None),
        }
    }

    pub(super) fn route_function(&self, use_site: Node<'tree>) -> Option<Node<'tree>> {
        if use_site.kind() != "identifier" {
            return None;
        }
        match self.lookup(use_site) {
            Lookup::Bound(Binding::Function(function) | Binding::RouteCandidate(function))
                if function.end_byte() <= use_site.start_byte() =>
            {
                Some(*function)
            }
            _ => None,
        }
    }

    pub(super) fn owns_value(&self, name: Node<'tree>, expression: Node<'tree>) -> bool {
        matches!(self.lookup(name), Lookup::Bound(Binding::Value { expression: value, .. })
            if *value == unparenthesized(expression))
    }

    pub(super) fn redirected(&self, name: Node<'tree>) -> bool {
        scopes(name)
            .next()
            .and_then(|(scope, _)| self.redirected_names(scope))
            .is_some_and(|redirected| redirected.contains(text(name, self.source)))
    }

    pub(super) fn redirected_names(&self, scope: Node<'tree>) -> Option<&HashSet<&'source str>> {
        self.scopes.get(&scope.id()).map(|scope| &scope.redirected)
    }

    pub(super) fn value(&self, use_site: Node<'tree>) -> Option<(Node<'tree>, Node<'tree>)> {
        self.stable_value(use_site, false)
    }

    pub(super) fn is_unchanged_parameter(&self, use_site: Node<'tree>) -> bool {
        matches!(self.lookup(use_site), Lookup::Bound(Binding::Parameter))
    }

    pub(super) fn is_parameter_with_member_writes(
        &self,
        use_site: Node<'tree>,
        permits: impl Fn(Node<'tree>) -> bool,
    ) -> bool {
        matches!(
            self.lookup_with_member_writes(use_site, permits),
            Lookup::Bound(Binding::Parameter)
        )
    }

    pub(super) fn value_with_member_writes(
        &self,
        use_site: Node<'tree>,
        permits: impl Fn(Node<'tree>) -> bool,
    ) -> Option<(Node<'tree>, Node<'tree>)> {
        self.stable_value_with_member_writes(use_site, false, permits)
    }

    pub(super) fn module_value_with_member_writes(
        &self,
        use_site: Node<'tree>,
        permits: impl Fn(Node<'tree>) -> bool,
    ) -> Option<(Node<'tree>, Node<'tree>)> {
        self.stable_value_with_member_writes(use_site, true, permits)
    }

    pub(super) fn private_local_value(
        &self,
        use_site: Node<'tree>,
        until: usize,
    ) -> Option<Node<'tree>> {
        self.private_local_binding(use_site, until)
            .map(|(value, _)| value)
    }

    pub(super) fn private_local_binding(
        &self,
        use_site: Node<'tree>,
        until: usize,
    ) -> Option<(Node<'tree>, Node<'tree>)> {
        let (initializer, declaration) = self.value(use_site)?;
        let (body, scope) = scopes(use_site).next()?;
        if !matches!(scope, Scope::Function(_)) {
            return None;
        }
        let name = text(use_site, self.source);
        // Another reference could mutate the mapping or pass it to an opaque call.
        (!descendants(body).any(|node| {
            node.kind() == "identifier"
                && node != use_site
                && !is_keyword_label(node)
                && declaration.end_byte() <= node.start_byte()
                && node.start_byte() < until
                && text(node, self.source) == name
        }))
        .then_some((initializer, declaration))
    }

    pub(super) fn private_dictionary(
        &self,
        value: Node<'tree>,
        until: usize,
    ) -> Option<Node<'tree>> {
        let node = self.private_expression(value, until)?;
        (node.kind() == "dictionary").then_some(node)
    }

    pub(super) fn private_expression(
        &self,
        value: Node<'tree>,
        until: usize,
    ) -> Option<Node<'tree>> {
        let mut node = unparenthesized(value);
        while node.kind() == "identifier" {
            node = self.private_local_value(node, until)?;
        }
        Some(node)
    }

    pub(super) fn active_context_binding(
        &self,
        reference: Node<'tree>,
    ) -> Option<(Node<'tree>, bool)> {
        if self.redirected(reference) {
            return None;
        }
        let name = text(reference, self.source);
        let owners = std::iter::successors(reference.parent(), Node::parent).take_while(|node| {
            !matches!(
                node.kind(),
                "function_definition" | "lambda" | "class_definition"
            )
        });
        for statement in owners.filter(|node| node.kind() == "with_statement") {
            let body = statement.child_by_field_name("body")?;
            if !body.byte_range().contains(&reference.start_byte()) {
                continue;
            }
            let clause = children(statement).find(|node| node.kind() == "with_clause")?;
            let mut aliases = children(clause).filter_map(|item| {
                let value = item.child_by_field_name("value")?;
                let alias = value.child_by_field_name("alias")?;
                (text(alias, self.source) == name)
                    .then(|| children(value).find(|part| *part != alias && !part.is_extra()))?
            });
            let Some(manager) = aliases.next() else {
                continue;
            };
            if aliases.next().is_some()
                || descendants(body).any(|node| alters_binding(node, name, self.source))
            {
                return None;
            }
            let asynchronous = statement
                .children(&mut statement.walk())
                .any(|part| part.kind() == "async");
            return Some((manager, asynchronous));
        }
        None
    }

    pub(super) fn preceding_assignment(
        &self,
        reference: Node<'tree>,
        until: usize,
    ) -> Option<(Node<'tree>, Node<'tree>)> {
        if reference.kind() != "identifier"
            || self.redirected(reference)
            || !matches!(
                scopes(reference).next()?,
                (_, Scope::Function(_) | Scope::Module)
            )
        {
            return None;
        }
        let name = text(reference, self.source);
        let statement =
            std::iter::successors(Some(reference), |node| node.parent()).find(|node| {
                node.parent()
                    .is_some_and(|parent| matches!(parent.kind(), "block" | "module"))
            })?;
        let mentions_name = |node: Node<'_>| {
            node.kind() == "identifier"
                && text(node, self.source) == name
                && !is_keyword_label(node)
                && !node.parent().is_some_and(|parent| {
                    parent.kind() == "attribute"
                        && parent.child_by_field_name("attribute") == Some(node)
                })
        };
        if descendants(statement).any(|node| node != reference && mentions_name(node)) {
            return None;
        }
        if until > statement.end_byte()
            && descendants(statement.parent()?).any(|node| {
                statement.end_byte() <= node.start_byte()
                    && node.start_byte() < until
                    && mentions_name(node)
            })
        {
            return None;
        }
        let prior = std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling)
            .find(|statement| descendants(*statement).any(mentions_name))?;
        let assignment = (prior.kind() == "expression_statement")
            .then(|| children(prior).find(|node| !node.is_extra()))??;
        let left = assignment.child_by_field_name("left")?;
        if assignment.kind() != "assignment" || !mentions_name(left) {
            return None;
        }
        let value = unparenthesized(assignment.child_by_field_name("right")?);
        Some((value, prior))
    }

    pub(super) fn value_with_module_scope(
        &self,
        use_site: Node<'tree>,
    ) -> Option<(Node<'tree>, Node<'tree>)> {
        self.stable_value(use_site, true)
    }

    fn stable_value(
        &self,
        use_site: Node<'tree>,
        allow_module: bool,
    ) -> Option<(Node<'tree>, Node<'tree>)> {
        self.stable_value_with_member_writes(use_site, allow_module, |_| false)
    }

    fn stable_value_with_member_writes(
        &self,
        use_site: Node<'tree>,
        allow_module: bool,
        permits: impl Fn(Node<'tree>) -> bool,
    ) -> Option<(Node<'tree>, Node<'tree>)> {
        if use_site.kind() != "identifier" {
            return None;
        }
        let Lookup::Bound(Binding::Value {
            expression,
            extent,
            declaration,
        }) = self.lookup_with_member_writes(use_site, permits)
        else {
            return None;
        };
        // Only a direct module initializer can outlive its executable scope.
        (declaration.end_byte() <= use_site.start_byte()
            && extent.start_byte() <= use_site.start_byte()
            && use_site.end_byte() <= extent.end_byte()
            && ((allow_module && extent.kind() == "module")
                || scopes(use_site).next() == scopes(*expression).next()))
        .then_some((*expression, *declaration))
    }

    fn lookup(&self, identifier: Node<'tree>) -> Lookup<'_, 'tree> {
        self.lookup_with_member_writes(identifier, |_| false)
    }

    fn lookup_with_member_writes(
        &self,
        identifier: Node<'tree>,
        permits: impl Fn(Node<'tree>) -> bool,
    ) -> Lookup<'_, 'tree> {
        let name = text(identifier, self.source);
        for (depth, (scope_node, scope)) in scopes(identifier).enumerate() {
            // A class namespace is not an enclosing lexical scope for methods.
            if depth > 0 && scope == Scope::Class {
                continue;
            }
            let Some(names) = self.scopes.get(&scope_node.id()) else {
                continue;
            };
            if names.opaque
                || names
                    .member_writes
                    .get(name)
                    .is_some_and(|writes| writes.iter().any(|node| !permits(*node)))
            {
                return Lookup::Ambiguous;
            }
            if let Some(binding) = names.bindings.get(name) {
                return Lookup::Bound(binding);
            }
        }
        Lookup::Unbound
    }

    fn index(&mut self, node: Node<'tree>) {
        match node.kind() {
            "function_definition" | "class_definition" | "lambda" => {
                if let (Some(name), Some((scope, kind))) =
                    (node.child_by_field_name("name"), scopes(node).next())
                {
                    let binding = match (node.kind(), node.parent()) {
                        ("function_definition", Some(parent))
                            if parent == scope && kind == Scope::Module =>
                        {
                            Binding::Function(node)
                        }
                        ("function_definition", Some(parent))
                            if (parent == scope
                                || (parent.kind() == "decorated_definition"
                                    && parent.parent() == Some(scope)))
                                && matches!(kind, Scope::Module | Scope::Function(_)) =>
                        {
                            Binding::RouteCandidate(node)
                        }
                        ("class_definition", Some(parent)) if parent == scope => {
                            Binding::Class(node)
                        }
                        _ => Binding::Ambiguous,
                    };
                    self.record(scope, name, binding);
                }
                if let Some(body) = node.child_by_field_name("body") {
                    if node.child_by_field_name("type_parameters").is_some() {
                        self.names(body).opaque = true;
                    }
                    if let Some(parameters) = node.child_by_field_name("parameters") {
                        for parameter in children(parameters) {
                            let name = match parameter.kind() {
                                "typed_parameter" => children(parameter).next(),
                                "default_parameter" | "typed_default_parameter" => {
                                    parameter.child_by_field_name("name")
                                }
                                _ => Some(parameter),
                            };
                            if let Some(name) = name {
                                if name.kind() == "identifier" {
                                    self.record(body, name, Binding::Parameter);
                                } else {
                                    self.shadow_target(body, name);
                                }
                            }
                        }
                    }
                }
            }
            "import_statement" | "import_from_statement" => {
                if let Some((scope, kind)) = scopes(node).next() {
                    // An unreachable module import does not assign a global. Function
                    // imports still determine lexical local names at compile time.
                    if kind == Scope::Module && in_unreachable_suite(node) {
                        return;
                    }
                    self.index_import(scope, node);
                }
            }
            "assignment"
            | "augmented_assignment"
            | "for_statement"
            | "for_in_clause"
            | "as_pattern"
            | "except_clause"
            | "delete_statement"
            | "named_expression"
            | "case_pattern"
            | "type_alias_statement" => self.index_targets(node),
            "global_statement" | "nonlocal_statement" => self.index_scope_declaration(node),
            _ => {}
        }
    }

    fn index_targets(&mut self, node: Node<'tree>) {
        let kind = node.kind();
        let Some((scope, _)) = scopes(node).find(|(_, scope)| {
            kind != "named_expression" || !matches!(scope, Scope::Comprehension | Scope::Generator)
        }) else {
            return;
        };

        match kind {
            "delete_statement" => {
                for target in children(node) {
                    self.shadow_target(scope, target);
                }
            }
            "case_pattern" | "type_alias_statement" => {
                let pattern = node.child_by_field_name("left").unwrap_or(node);
                for name in descendants(pattern).filter(|part| part.kind() == "identifier") {
                    self.record(scope, name, Binding::Ambiguous);
                }
            }
            _ => {
                let field = match kind {
                    "as_pattern" | "except_clause" => "alias",
                    "named_expression" => "name",
                    _ => "left",
                };
                if let Some(target) = node.child_by_field_name(field) {
                    if let Some((name, binding)) = value_binding(node, target) {
                        self.record(scope, name, binding);
                        return;
                    }
                    self.shadow_target(scope, target);
                }
            }
        }
    }

    fn index_scope_declaration(&mut self, node: Node<'tree>) {
        let global = node.kind() == "global_statement";
        for (depth, (scope, kind)) in scopes(node).enumerate() {
            // A declaration can redirect writes into another scope. Invalidate
            // that name there as well, even if the write is conditional.
            let redirected = if global {
                kind == Scope::Module
            } else {
                matches!(kind, Scope::Function(_))
            };
            if depth == 0 || redirected {
                for name in children(node) {
                    let identifier = text(name, self.source);
                    self.names(scope).redirected.insert(identifier);
                    self.record(scope, name, Binding::Ambiguous);
                }
            }
        }
    }

    fn index_import(&mut self, scope: Node<'tree>, statement: Node<'tree>) {
        let module = statement.child_by_field_name("module_name");
        if children(statement).any(|child| child.kind() == "wildcard_import") {
            self.names(scope).opaque = true;
            return;
        }
        let Some(suite) = statement.parent() else {
            return;
        };
        let mut cursor = statement.walk();
        for item in statement.children_by_field_name("name", &mut cursor) {
            let (binding, imported) = if item.kind() == "aliased_import" {
                let (Some(alias), Some(name)) = (
                    item.child_by_field_name("alias"),
                    item.child_by_field_name("name"),
                ) else {
                    continue;
                };
                (alias, dotted_name(name, self.source))
            } else {
                let Some(root) = children(item).next() else {
                    continue;
                };
                (root, text(root, self.source).into())
            };
            let name = if let Some(module) = module {
                if module.kind() == "relative_import" {
                    let prefix = text(module, self.source).trim();
                    let separator = if prefix.ends_with('.') { "" } else { "." };
                    format!("{prefix}{separator}{imported}")
                } else {
                    format!("{}.{}", dotted_name(module, self.source), imported)
                }
            } else {
                imported
            };
            self.record(
                scope,
                binding,
                if suite == scope || suite.kind() == "block" {
                    Binding::Import {
                        name,
                        statement,
                        conditional_suite: (suite != scope).then_some(suite),
                    }
                } else {
                    Binding::Ambiguous
                },
            );
        }
    }

    fn shadow_target(&mut self, scope: Node<'tree>, target: Node<'tree>) {
        match target.kind() {
            "identifier" => self.record(scope, target, Binding::Ambiguous),
            "attribute" | "subscript" => self.record_member_write(scope, target),
            "as_pattern_target"
            | "list_pattern"
            | "tuple_pattern"
            | "pattern_list"
            | "list_splat_pattern"
            | "dictionary_splat_pattern"
            | "tuple"
            | "list"
            | "expression_list"
            | "parenthesized_expression" => {
                for part in children(target) {
                    self.shadow_target(scope, part);
                }
            }
            _ => {}
        }
    }

    fn names(&mut self, scope: Node<'tree>) -> &mut Names<'source, 'tree> {
        self.scopes.entry(scope.id()).or_default()
    }

    fn record_member_write(&mut self, scope: Node<'tree>, target: Node<'tree>) {
        let mut root = target;
        loop {
            let field = match root.kind() {
                "attribute" => "object",
                "subscript" => "value",
                "identifier" => break,
                _ => return,
            };
            let Some(base) = root.child_by_field_name(field) else {
                return;
            };
            root = base;
        }
        let name = text(root, self.source);
        let names = self.names(scope);
        if !name.is_ascii() {
            names.opaque = true;
        }
        names.member_writes.entry(name).or_default().push(target);
    }

    fn record(&mut self, scope: Node<'tree>, node: Node<'tree>, binding: Binding<'tree>) {
        let name = text(node, self.source);
        let names = self.names(scope);
        if !name.is_ascii() {
            // Python normalizes identifiers. A differently spelled non-ASCII
            // binding could shadow an ASCII name.
            names.opaque = true;
        }
        names
            .bindings
            .entry(name)
            .and_modify(|old| {
                if !matches!((&*old, &binding),
                    (Binding::Import { name: existing, conditional_suite: None, .. },
                     Binding::Import { name: new, conditional_suite: None, .. })
                        if existing == new)
                {
                    *old = Binding::Ambiguous;
                }
            })
            .or_insert(binding);
    }
}

fn value_binding<'tree>(
    declaration: Node<'tree>,
    target: Node<'tree>,
) -> Option<(Node<'tree>, Binding<'tree>)> {
    let name = if target.kind() == "as_pattern_target" {
        children(target).find(|child| !child.is_extra())?
    } else {
        target
    };
    if name.kind() != "identifier" {
        return None;
    }
    let (expression, extent) = match declaration.kind() {
        "assignment" => {
            let statement = declaration
                .parent()
                .filter(|node| node.kind() == "expression_statement")?;
            let suite = statement.parent()?;
            if !matches!(suite.kind(), "module" | "block") {
                return None;
            }
            (declaration.child_by_field_name("right")?, suite)
        }
        "as_pattern" => {
            let item = std::iter::successors(declaration.parent(), Node::parent)
                .find(|parent| parent.kind() != "parenthesized_expression")?;
            if item.kind() != "with_item" {
                return None;
            }
            let with = item.parent()?.parent()?;
            let expression =
                children(declaration).find(|child| !child.is_extra() && *child != target)?;
            (expression, with.child_by_field_name("body")?)
        }
        _ => return None,
    };
    let expression = unparenthesized(expression);
    if declaration.kind() != "assignment" && expression.kind() != "call" {
        return None;
    }
    Some((
        name,
        Binding::Value {
            expression,
            extent,
            declaration,
        },
    ))
}

fn is_keyword_label(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == "keyword_argument" && parent.child_by_field_name("name") == Some(node)
    })
}

fn dotted_name(node: Node<'_>, source: &str) -> String {
    children(node)
        .filter(|part| part.kind() == "identifier")
        .map(|part| text(part, source))
        .collect::<Vec<_>>()
        .join(".")
}

fn alters_binding(node: Node<'_>, name: &str, source: &str) -> bool {
    let touches = |target| {
        descendants(target).any(|part| part.kind() == "identifier" && text(part, source) == name)
    };
    let field = match node.kind() {
        "assignment" | "augmented_assignment" | "for_statement" => "left",
        "named_expression" | "class_definition" | "function_definition" => "name",
        "as_pattern" | "except_clause" => "alias",
        "delete_statement" | "import_statement" | "import_from_statement" => return touches(node),
        _ => return false,
    };
    node.child_by_field_name(field).is_some_and(touches)
}
