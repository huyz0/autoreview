use super::super::is_function;
use super::{children, descendants, field_text, inside_named_expression, text, Node, NodeCalls};

impl<'t> NodeCalls<'t, '_> {
    pub fn string_value(
        &self,
        mut value: Node<'t>,
        writes: &super::BindingWrites<'_>,
    ) -> Option<Node<'t>> {
        for _ in 0..12 {
            value = super::unparenthesized(value)?;
            match value.kind() {
                "string" | "template_string" => return Some(value),
                "identifier" | "shorthand_property_identifier" => {
                    value = self.stable_initializer(value, writes)?;
                }
                _ => return None,
            }
        }
        None
    }

    pub fn options_object(&self, argument: Node<'t>, call: Node<'t>) -> Option<Node<'t>> {
        let object = if argument.kind() == "identifier" {
            self.unescaped_const_initializer(argument, call)?
        } else {
            argument
        };
        (object.kind() == "object").then_some(object)
    }

    pub fn const_initializer(&self, binding: Node<'t>) -> Option<Node<'t>> {
        let binding = super::unparenthesized(binding)?;
        let name = text(binding, self.source);
        if binding.kind() != "identifier" {
            return None;
        }
        self.const_named_initializer(name, binding)
    }

    pub fn const_named_initializer(&self, name: &str, position: Node<'t>) -> Option<Node<'t>> {
        if inside_named_expression(position, name, self.source) {
            return None;
        }
        let scope = self.scopes.visible(name, position)?;
        let (decl, value) = const_value(scope, name, self.source)?;
        (decl.end_byte() <= position.start_byte()).then_some(value)
    }

    pub fn single_use_const_initializer(&self, reference: Node<'t>) -> Option<Node<'t>> {
        let binding = self.unique_binding(reference)?;
        let declaration = binding.parent()?.parent()?;
        let name = text(reference, self.source);
        if declaration.parent()?.kind() == "export_statement"
            || descendants(self.root).any(|node| {
                node != binding
                    && node != reference
                    && matches!(node.kind(), "identifier" | "shorthand_property_identifier")
                    && text(node, self.source) == name
                    && self.unique_binding(node) == Some(binding)
            })
        {
            return None;
        }
        self.const_initializer(reference)
    }

    pub fn stable_initializer(
        &self,
        reference: Node<'t>,
        writes: &super::BindingWrites<'_>,
    ) -> Option<Node<'t>> {
        let binding = self.unique_binding(reference)?;
        if writes.reassigned(binding) {
            return None;
        }
        self.declared_initializer(reference)
    }

    pub fn file_initializer(
        &self,
        reference: Node<'t>,
        writes: &super::BindingWrites<'_>,
    ) -> Option<Node<'t>> {
        let binding = self.unique_binding(reference)?;
        let declarator = binding.parent()?;
        let declaration = declarator.parent()?;
        if writes.reassigned(binding)
            || declarator.kind() != "variable_declarator"
            || declarator.child_by_field_name("name") != Some(binding)
            || declarator.end_byte() > reference.start_byte()
            || !matches!(
                declaration.kind(),
                "lexical_declaration" | "variable_declaration"
            )
            || declaration.parent()?.kind() != "program"
        {
            return None;
        }
        declarator.child_by_field_name("value")
    }

    pub(super) fn declared_initializer(&self, reference: Node<'t>) -> Option<Node<'t>> {
        let reference = super::unparenthesized(reference)?;
        let binding = self.unique_binding(reference)?;
        let declarator = binding.parent()?;
        if declarator.kind() != "variable_declarator"
            || declarator.child_by_field_name("name") != Some(binding)
            || declarator.end_byte() > reference.start_byte()
        {
            return None;
        }
        let declaration = declarator.parent()?;
        let container = declaration.parent()?;
        let scope = self.binding_scope(reference)?;
        let function_body =
            is_function(scope) && scope.child_by_field_name("body") == Some(container);
        if !matches!(
            declaration.kind(),
            "lexical_declaration" | "variable_declaration"
        ) || (container != scope && !function_body)
        {
            return None;
        }
        let mutable = declaration
            .child(0)
            .is_none_or(|token| token.kind() != "const");
        if mutable && enclosing_function(declarator) != enclosing_function(reference) {
            return None;
        }
        declarator.child_by_field_name("value")
    }

    pub fn unescaped_const_initializer(
        &self,
        options: Node<'t>,
        call: Node<'t>,
    ) -> Option<Node<'t>> {
        let name = text(options, self.source);
        if inside_named_expression(options, name, self.source) {
            return None;
        }
        let scope = self.scopes.visible(name, options)?;
        let (declaration, object) = const_value(scope, name, self.source)?;
        let statement = containing_statement(call, scope)?;
        if declaration.end_byte() > statement.start_byte()
            || descendants(scope).any(|node| {
                node.start_byte() < options.start_byte()
                    && !declaration.byte_range().contains(&node.start_byte())
                    && matches!(node.kind(), "identifier" | "shorthand_property_identifier")
                    && text(node, self.source) == name
            })
        {
            return None;
        }
        Some(object)
    }
}

fn enclosing_function(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.parent(), Node::parent).find(|scope| {
        is_function(*scope)
            || matches!(
                scope.kind(),
                "generator_function" | "generator_function_declaration"
            )
    })
}

fn containing_statement<'t>(call: Node<'t>, scope: Node<'t>) -> Option<Node<'t>> {
    std::iter::successors(Some(call), |node| node.parent())
        .take_while(|node| {
            !is_function(*node)
                && !matches!(
                    node.kind(),
                    "statement_block"
                        | "if_statement"
                        | "for_statement"
                        | "for_in_statement"
                        | "while_statement"
                        | "do_statement"
                        | "switch_statement"
                )
        })
        .find(|node| node.parent() == Some(scope))
}

fn const_value<'t>(scope: Node<'t>, name: &str, source: &str) -> Option<(Node<'t>, Node<'t>)> {
    let mut declarations =
        const_declarations(scope).filter(|decl| field_text(*decl, "name", source) == Some(name));
    let decl = declarations.next()?;
    (declarations.next().is_none()).then_some((decl, decl.child_by_field_name("value")?))
}

pub(super) fn const_declarations(scope: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(scope)
        .filter(|statement| {
            statement.kind() == "lexical_declaration"
                && statement
                    .child(0)
                    .is_some_and(|token| token.kind() == "const")
        })
        .flat_map(children)
}
