mod local_values;
mod writes;

pub(in crate::analyzers::framework_checks) use writes::BindingWrites;

use local_values::const_declarations;
use tree_sitter::Node;

use super::{field_text, first_argument, imports_from, BindingScopes};
use crate::analyzers::framework_checks::{children, descendants, text};

pub(in crate::analyzers::framework_checks) struct NodeCalls<'tree, 'source> {
    root: Node<'tree>,
    source: &'source str,
    scopes: BindingScopes<'tree, 'source>,
}

impl<'t, 's> NodeCalls<'t, 's> {
    pub fn new(root: Node<'t>, source: &'s str) -> Self {
        Self {
            root,
            source,
            scopes: BindingScopes::new(root, source),
        }
    }

    pub fn resolve<'m>(&self, call: Node<'t>, modules: &[&'m str]) -> Option<(&'m str, &'s str)> {
        let callee = match call.kind() {
            "call_expression" => call.child_by_field_name("function")?,
            "new_expression" => call.child_by_field_name("constructor")?,
            _ => return None,
        };
        self.resolve_reference(callee, modules)
    }

    pub fn stable_api_method<'m>(
        &self,
        call: Node<'t>,
        modules: &[&'m str],
        writes: &BindingWrites<'_>,
    ) -> Option<(&'m str, &'s str)> {
        let field = match call.kind() {
            "call_expression" => "function",
            "new_expression" => "constructor",
            _ => return None,
        };
        self.stable_api_reference(call.child_by_field_name(field)?, modules, writes)
    }

    pub(in crate::analyzers::framework_checks) fn stable_api_reference<'m>(
        &self,
        mut callee: Node<'t>,
        modules: &[&'m str],
        writes: &BindingWrites<'_>,
    ) -> Option<(&'m str, &'s str)> {
        for _ in 0..12 {
            callee = unparenthesized(callee)?;
            if let Some(receiver) = callee.child_by_field_name("object") {
                let method = match callee.kind() {
                    "member_expression" => field_text(callee, "property", self.source)?,
                    "subscript_expression" => {
                        string_literal(callee.child_by_field_name("index")?, self.source)?
                    }
                    _ => return None,
                };
                return Some((
                    self.stable_namespace(receiver, modules, method, writes)?,
                    method,
                ));
            }
            if self
                .unique_reference_binding(callee)
                .is_some_and(|binding| writes.reassigned(binding))
            {
                return None;
            }
            if let Some((module, method)) = self
                .resolve_reference(callee, modules)
                .or_else(|| self.required_namespace_export(callee, modules))
            {
                return (!writes.namespace_member_changed(&[module], |member| member == method))
                    .then_some((module, method));
            }
            callee = self.stable_initializer(callee, writes)?;
        }
        None
    }

    pub(in crate::analyzers::framework_checks) fn stable_api_export_method<'m>(
        &self,
        call: Node<'t>,
        modules: &[&'m str],
        writes: &BindingWrites<'_>,
    ) -> Option<(&'m str, &'s str, &'s str)> {
        self.stable_api_export_member(call.child_by_field_name("function")?, modules, writes)
    }

    pub(in crate::analyzers::framework_checks) fn stable_api_export_member<'m>(
        &self,
        expression: Node<'t>,
        modules: &[&'m str],
        writes: &BindingWrites<'_>,
    ) -> Option<(&'m str, &'s str, &'s str)> {
        let (receiver, method) = self.member(unparenthesized(expression)?)?;
        if self
            .unique_reference_binding(receiver)
            .is_some_and(|binding| writes.member_changed(binding, |name| name == method))
        {
            return None;
        }
        let (module, export) = self.stable_api_reference(receiver, modules, writes)?;
        (!writes.export_member_changed(&[module], export, |name| name == method))
            .then_some((module, export, method))
    }

    pub fn stable_namespace<'m>(
        &self,
        mut value: Node<'t>,
        modules: &[&'m str],
        method: &str,
        writes: &BindingWrites<'_>,
    ) -> Option<&'m str> {
        for _ in 0..12 {
            value = unparenthesized(value)?;
            if self
                .unique_reference_binding(value)
                .is_some_and(|binding| writes.member_changed(binding, |member| member == method))
            {
                return None;
            }
            if let Some(module) = self.namespace_module(value, modules) {
                return (!writes.namespace_member_changed(&[module], |member| member == method))
                    .then_some(module);
            }
            value = self.stable_initializer(value, writes)?;
        }
        None
    }

    pub fn stable_function(
        &self,
        mut value: Node<'t>,
        writes: &BindingWrites<'_>,
    ) -> Option<Node<'t>> {
        for _ in 0..12 {
            value = unparenthesized(value)?;
            match value.kind() {
                "arrow_function" | "function_expression" => return Some(value),
                "identifier" => {
                    let binding = self.unique_binding(value)?;
                    let parent = binding.parent()?;
                    if parent.kind() == "function_declaration"
                        && parent.child_by_field_name("name") == Some(binding)
                        && !writes.reassigned(binding)
                    {
                        return Some(parent);
                    }
                    value = self.stable_initializer(value, writes)?;
                }
                _ => return None,
            }
        }
        None
    }

    pub fn resolve_reference<'m>(
        &self,
        mut reference: Node<'t>,
        modules: &[&'m str],
    ) -> Option<(&'m str, &'s str)> {
        while reference.kind() == "parenthesized_expression" {
            reference = children(reference).find(|node| node.kind() != "comment")?;
        }
        match reference.kind() {
            "member_expression" | "subscript_expression" => {
                let member = if reference.kind() == "member_expression" {
                    field_text(reference, "property", self.source)?
                } else {
                    string_literal(reference.child_by_field_name("index")?, self.source)?
                };
                (member != "default").then_some(())?;
                let module =
                    self.namespace_module(reference.child_by_field_name("object")?, modules)?;
                Some((module, member))
            }
            "identifier" => self.imported_function(reference, modules),
            "call_expression" => Some((self.required_module(reference, modules)?, "default")),
            _ => None,
        }
    }

    pub fn stable_default_call(
        &self,
        call: Node<'t>,
        module: &str,
        writes: &BindingWrites<'_>,
    ) -> bool {
        let Some(callee) = call
            .child_by_field_name("function")
            .and_then(unparenthesized)
        else {
            return false;
        };
        if call.kind() != "call_expression" {
            return false;
        }
        if callee.kind() == "identifier" && self.binding_scope(callee).is_some() {
            return self.required_import(callee, &[module]) == Some(module)
                && self
                    .unique_binding(callee)
                    .is_some_and(|binding| !writes.reassigned(binding))
                || self
                    .stable_initializer(callee, writes)
                    .is_some_and(|value| self.required_module(value, &[module]) == Some(module));
        }
        self.resolve(call, &[module]) == Some((module, "default"))
    }

    fn imported_function<'m>(
        &self,
        target: Node<'t>,
        modules: &[&'m str],
    ) -> Option<(&'m str, &'s str)> {
        let local = text(target, self.source);
        if inside_named_expression(target, local, self.source) {
            return None;
        }
        if let Some(scope) = self.scopes.visible(local, target) {
            return self
                .required_import(target, modules)
                .map(|module| (module, "default"))
                .or_else(|| self.local_require(target, scope, modules));
        }
        modules.iter().find_map(|&module| {
            self.runtime_imports(module)
                .flat_map(descendants)
                .filter_map(|node| imported_name(node, self.source))
                .find_map(|(name, binding)| (local == binding).then_some((module, name)))
        })
    }

    fn local_require<'m>(
        &self,
        use_site: Node<'t>,
        scope: Node<'t>,
        modules: &[&'m str],
    ) -> Option<(&'m str, &'s str)> {
        let (member, value) = self.local_require_binding(use_site, scope)?;
        Some((self.required_module(value, modules)?, member))
    }

    fn required_namespace_export<'m>(
        &self,
        use_site: Node<'t>,
        modules: &[&'m str],
    ) -> Option<(&'m str, &'s str)> {
        let scope = self.binding_scope(use_site)?;
        let (member, value) = self.local_require_binding(use_site, scope)?;
        if member == "default" {
            return None;
        }
        // A named destructure may read a local namespace initialized from require.
        let namespace = self.const_initializer(value)?;
        Some((self.required_module(namespace, modules)?, member))
    }

    fn local_require_binding(
        &self,
        use_site: Node<'t>,
        scope: Node<'t>,
    ) -> Option<(&'s str, Node<'t>)> {
        let name = text(use_site, self.source);
        let mut bindings = const_declarations(scope).filter_map(|decl| {
            let pattern = decl.child_by_field_name("name")?;
            let member = require_binding(pattern, name, self.source)?;
            let value = decl.child_by_field_name("value")?;
            (value.end_byte() <= use_site.start_byte()).then_some((member, value))
        });
        let (member, value) = bindings.next()?;
        (bindings.next().is_none()).then_some(())?;
        Some((member, value))
    }

    pub fn namespace_module<'m>(&self, object: Node<'t>, modules: &[&'m str]) -> Option<&'m str> {
        if modules.is_empty() {
            return None;
        }
        if object.kind() == "call_expression" {
            return self.required_module(object, modules);
        }
        let local = text(object, self.source);
        if !matches!(
            object.kind(),
            "identifier" | "shorthand_property_identifier"
        ) || inside_named_expression(object, local, self.source)
        {
            return None;
        }
        if let Some(scope) = self.scopes.visible(local, object) {
            if let Some(module) = self.required_import(object, modules) {
                return Some(module);
            }
            let (module, member) = self.local_require(object, scope, modules)?;
            return (member == "default").then_some(module);
        }
        modules.iter().find_map(|&module| {
            self.runtime_imports(module)
                .flat_map(descendants)
                .any(|node| match node.kind() {
                    "namespace_import" => {
                        children(node).any(|binding| text(binding, self.source) == local)
                    }
                    _ => imported_name(node, self.source) == Some(("default", local)),
                })
                .then_some(module)
        })
    }

    fn required_import<'m>(&self, reference: Node<'t>, modules: &[&'m str]) -> Option<&'m str> {
        let declaration = self.unique_binding(reference)?.parent()?;
        if declaration.kind() != "import_require_clause" || has_type_modifier(declaration.parent()?)
        {
            return None;
        }
        let module = string_literal(declaration.child_by_field_name("source")?, self.source)?;
        modules.iter().copied().find(|name| *name == module)
    }

    fn required_module<'m>(&self, call: Node<'t>, modules: &[&'m str]) -> Option<&'m str> {
        if call.kind() != "call_expression"
            || field_text(call, "function", self.source) != Some("require")
            || self.scopes.visible("require", call).is_some()
            || inside_named_expression(call, "require", self.source)
            || imports_binding(self.root, "require", self.source)
        {
            return None;
        }
        let specifier = string_literal(first_argument(call)?, self.source)?;
        modules.iter().copied().find(|module| *module == specifier)
    }

    fn runtime_imports<'a>(
        &'a self,
        specifier: &'a str,
    ) -> impl Iterator<Item = Node<'t>> + use<'t, 'a> {
        imports_from(self.root, self.source, specifier).filter(|import| !has_type_modifier(*import))
    }

    pub fn esm_default_import(&self, reference: Node<'t>, module: &str) -> Option<Node<'t>> {
        let binding = self.unique_reference_binding(reference)?;
        let imported = binding
            .parent()
            .filter(|parent| parent.kind() == "import_specifier")
            .unwrap_or(binding);
        if imported_name(imported, self.source) != Some(("default", text(binding, self.source))) {
            return None;
        }
        let declaration = std::iter::successors(binding.parent(), Node::parent)
            .find(|node| node.kind() == "import_statement")?;
        self.runtime_imports(module)
            .find(|statement| *statement == declaration)
    }

    pub fn unshadowed(&self, identifier: Node<'t>) -> bool {
        let name = text(identifier, self.source);
        matches!(
            identifier.kind(),
            "identifier" | "undefined" | "shorthand_property_identifier_pattern"
        ) && self.scopes.visible(name, identifier).is_none()
            && !inside_named_expression(identifier, name, self.source)
            && !imports_binding(self.root, name, self.source)
    }

    pub fn binding_scope(&self, binding: Node<'t>) -> Option<Node<'t>> {
        self.scopes.visible(text(binding, self.source), binding)
    }

    pub fn unique_binding(&self, reference: Node<'t>) -> Option<Node<'t>> {
        let reference = unparenthesized(reference)?;
        let name = text(reference, self.source);
        if !matches!(
            reference.kind(),
            "identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) || inside_named_expression(reference, name, self.source)
        {
            return None;
        }
        self.scopes.unique_visible_binding(name, reference)
    }

    pub fn unique_reference_binding(&self, reference: Node<'t>) -> Option<Node<'t>> {
        let reference = unparenthesized(reference)?;
        if self.binding_scope(reference).is_some() {
            return self.unique_binding(reference);
        }
        let name = text(reference, self.source);
        if !matches!(
            reference.kind(),
            "identifier" | "shorthand_property_identifier"
        ) || inside_named_expression(reference, name, self.source)
        {
            return None;
        }
        let mut bindings = children(self.root)
            .filter(|node| node.kind() == "import_statement" && !has_type_modifier(*node))
            .flat_map(descendants)
            .filter_map(|node| match node.kind() {
                "import_specifier" if !has_type_modifier(node) => node
                    .child_by_field_name("alias")
                    .or_else(|| node.child_by_field_name("name")),
                "identifier"
                    if matches!(node.parent()?.kind(), "namespace_import" | "import_clause") =>
                {
                    Some(node)
                }
                _ => None,
            })
            .filter(|binding| text(*binding, self.source) == name);
        let binding = bindings.next()?;
        bindings.next().is_none().then_some(binding)
    }

    pub fn direct_member_call(&self, call: Node<'t>) -> Option<(Node<'t>, &'s str)> {
        if call.kind() != "call_expression" || call.child_by_field_name("optional_chain").is_some()
        {
            return None;
        }
        let callee = call.child_by_field_name("function")?;
        if callee.child_by_field_name("optional_chain").is_some() {
            return None;
        }
        self.member(callee)
    }

    pub fn member(&self, node: Node<'t>) -> Option<(Node<'t>, &'s str)> {
        (node.kind() == "member_expression").then_some(())?;
        Some((
            node.child_by_field_name("object")?,
            field_text(node, "property", self.source)?,
        ))
    }
}

pub(in crate::analyzers::framework_checks) fn unparenthesized(
    mut node: Node<'_>,
) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        node = children(node).find(|child| child.kind() != "comment")?;
    }
    Some(node)
}

fn has_type_modifier(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    let result = node.children(&mut cursor).any(|part| part.kind() == "type");
    result
}

fn imported_name<'s>(node: Node<'_>, source: &'s str) -> Option<(&'s str, &'s str)> {
    match node.kind() {
        "identifier" if node.parent()?.kind() == "import_clause" => {
            Some(("default", text(node, source)))
        }
        "import_specifier" if !has_type_modifier(node) => {
            let name = field_text(node, "name", source)?;
            Some((name, field_text(node, "alias", source).unwrap_or(name)))
        }
        _ => None,
    }
}

fn destructured_member<'s>(pattern: Node<'_>, binding: &str, source: &'s str) -> Option<&'s str> {
    if pattern.kind() == "shorthand_property_identifier_pattern" {
        return (text(pattern, source) == binding).then_some(text(pattern, source));
    }
    let target = pattern.child_by_field_name("value")?;
    if pattern.kind() != "pair_pattern"
        || target.kind() != "identifier"
        || text(target, source) != binding
    {
        return None;
    }
    let key = pattern.child_by_field_name("key")?;
    if key.kind() == "property_identifier" {
        Some(text(key, source))
    } else {
        string_literal(key, source)
    }
}

fn require_binding<'s>(pattern: Node<'_>, name: &str, source: &'s str) -> Option<&'s str> {
    match pattern.kind() {
        "identifier" if text(pattern, source) == name => Some("default"),
        "object_pattern" => children(pattern)
            .find_map(|part| destructured_member(part, name, source))
            .filter(|member| *member != "default"),
        _ => None,
    }
}

pub(in crate::analyzers::framework_checks) fn property<'t>(
    object: Node<'t>,
    name: &str,
    source: &str,
) -> Option<(Node<'t>, Node<'t>)> {
    if object.kind() != "object" {
        return None;
    }
    // The nearest write wins. A spread or unknown key may replace any earlier value.
    for member in children(object)
        .rev()
        .filter(|member| member.kind() != "comment")
    {
        let key = match member.kind() {
            "pair" => member.child_by_field_name("key")?,
            "method_definition" => member.child_by_field_name("name")?,
            "shorthand_property_identifier" => member,
            _ => return None,
        };
        let spelling = text(key, source);
        if key.kind() == "computed_property_name" || spelling.contains('\\') {
            return None;
        }
        if spelling == name || string_literal(key, source) == Some(name) {
            return Some((member, member.child_by_field_name("value")?));
        }
    }
    None
}

pub(in crate::analyzers::framework_checks) fn literal_property<'tree>(
    object: Node<'tree>,
    wanted: &str,
    source: &str,
) -> Option<Option<Node<'tree>>> {
    if object.kind() != "object" {
        return None;
    }
    let mut found = None;
    for member in super::string_flow::meaningful_children(object).rev() {
        let key = match member.kind() {
            "pair" => member.child_by_field_name("key")?,
            "shorthand_property_identifier" => member,
            "method_definition" => member.child_by_field_name("name")?,
            _ if found.is_some() => continue,
            _ => return None,
        };
        let name = text(key, source);
        if key.kind() == "computed_property_name" || name.contains('\\') {
            if found.is_some() {
                continue;
            }
            return None;
        }
        let name = string_literal(key, source).unwrap_or(name);
        if name == "__proto__" {
            return None;
        }
        if name == wanted && found.is_none() {
            found = Some(if member.kind() == "shorthand_property_identifier" {
                member
            } else {
                member.child_by_field_name("value")?
            });
        }
    }
    Some(found)
}

pub(in crate::analyzers::framework_checks) fn string_literal<'s>(
    node: Node<'_>,
    source: &'s str,
) -> Option<&'s str> {
    if node.kind() != "string" || node.named_child_count() != 1 {
        return None;
    }
    let content = node.named_child(0)?;
    (content.kind() == "string_fragment").then(|| text(content, source))
}

pub(in crate::analyzers::framework_checks) fn blank_string_literal(node: Node<'_>, source: &str) -> bool {
    (node.kind() == "string" && matches!(text(node, source), "\"\"" | "''"))
        || string_literal(node, source).is_some_and(|value| value.trim().is_empty())
}

pub(in crate::analyzers::framework_checks) fn inside_named_expression(
    node: Node<'_>,
    expected: &str,
    source: &str,
) -> bool {
    std::iter::successors(node.parent(), |ancestor| ancestor.parent()).any(|ancestor| {
        matches!(
            ancestor.kind(),
            "function_expression" | "generator_function" | "class"
        ) && ancestor
            .child_by_field_name("name")
            .is_some_and(|name| text(name, source) == expected)
    })
}

pub(in crate::analyzers::framework_checks) fn imports_binding(
    root: Node<'_>,
    expected: &str,
    source: &str,
) -> bool {
    children(root)
        .filter(|node| node.kind() == "import_statement")
        .flat_map(descendants)
        .any(|node| {
            imported_name(node, source).is_some_and(|(_, binding)| binding == expected)
                || matches!(node.kind(), "namespace_import" | "import_require_clause")
                    && children(node).any(|binding| {
                        binding.kind() == "identifier" && text(binding, source) == expected
                    })
        })
}
