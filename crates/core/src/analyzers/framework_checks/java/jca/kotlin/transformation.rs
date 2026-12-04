use std::{borrow::Cow, collections::HashMap};

use tree_sitter::Node;

use super::{children, declared_name, plain_string, text};
use crate::analyzers::framework_checks::kotlin_syntax::statements;

pub(super) struct Constants<'source, 'tree> {
    source: &'source str,
    root: Node<'tree>,
    initializers: HashMap<&'source str, Node<'tree>>,
}

impl<'source, 'tree> Constants<'source, 'tree> {
    pub(super) fn new(
        source: &'source str,
        root: Node<'tree>,
        declarations: &HashMap<&str, usize>,
        imports: &[(&str, &str)],
    ) -> Self {
        let initializers = statements(root)
            .filter_map(|node| {
                let (name, initializer) = const_initializer(node, source)?;
                (declarations.get(name) == Some(&1)
                    && !imports.iter().any(|(import, _)| *import == name))
                .then_some((name, initializer))
            })
            .collect();
        Self {
            source,
            root,
            initializers,
        }
    }

    pub(super) fn value(&self, node: Node<'tree>) -> Option<Cow<'source, str>> {
        // Keep nonliteral values to plain top-level functions. Other
        // callables can introduce a receiver whose members hide file names.
        let scope = std::iter::successors(node.parent(), Node::parent).find(|scope| {
            matches!(
                scope.kind(),
                "function_declaration" | "anonymous_function" | "lambda_literal" | "class_body"
            )
        })?;
        if scope.kind() != "function_declaration" || scope.parent() != Some(self.root) {
            return None;
        }
        let name = scope.child_by_field_name("name")?;
        if statements(scope)
            .take_while(|part| *part != name)
            .any(|part| !matches!(part.kind(), "modifiers" | "type_parameters"))
        {
            return None;
        }
        let mut remaining = super::super::MAX_CONSTANT_NODES;
        self.constant_string(node, &mut remaining)
    }

    fn constant_string(&self, node: Node<'tree>, remaining: &mut u8) -> Option<Cow<'source, str>> {
        *remaining = remaining.checked_sub(1)?;
        match node.kind() {
            "string_literal" => plain_string(node, self.source).map(Cow::Borrowed),
            "parenthesized_expression" => self.constant_string(statements(node).next()?, remaining),
            "binary_expression" if node.child_by_field_name("operator")?.kind() == "+" => {
                let mut combined = self
                    .constant_string(node.child_by_field_name("left")?, remaining)?
                    .into_owned();
                combined.push_str(
                    &self.constant_string(node.child_by_field_name("right")?, remaining)?,
                );
                Some(Cow::Owned(combined))
            }
            "identifier" => {
                let name = text(node, self.source).trim_matches('`');
                self.constant_string(*self.initializers.get(name)?, remaining)
            }
            _ => None,
        }
    }
}

fn const_initializer<'source, 'tree>(
    node: Node<'tree>,
    source: &'source str,
) -> Option<(&'source str, Node<'tree>)> {
    if node.kind() != "property_declaration" || node.has_error() {
        return None;
    }
    let mut parts = statements(node);
    let modifiers = parts.next().filter(|part| part.kind() == "modifiers")?;
    if !children(modifiers)
        .any(|part| part.kind() == "property_modifier" && text(part, source) == "const")
        || !node
            .children(&mut node.walk())
            .any(|part| part.kind() == "val")
    {
        return None;
    }
    let variable = parts
        .next()
        .filter(|part| part.kind() == "variable_declaration")?;
    let name = declared_name(variable)?;
    let initializer = parts.next()?;
    if parts.next().is_some()
        || statements(variable)
            .nth(1)
            .is_some_and(|ty| !matches!(text(ty, source), "String" | "kotlin.String"))
    {
        return None;
    }
    Some((text(name, source).trim_matches('`'), initializer))
}
