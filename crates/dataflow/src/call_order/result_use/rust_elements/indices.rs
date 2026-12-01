use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use crate::lower::{rust::element_access, site::children};

use super::{descendants, in_body, Syntax};

mod fixed_cast;
mod integer;
use fixed_cast::{FixedType, FixedValue};
use integer::Integer;

const MAX_EXPRESSION_DEPTH: u8 = 64;

pub(super) struct Indices<'a, 'src> {
    source: &'src [u8],
    syntax: &'a Syntax<'src>,
    values: HashMap<usize, Known>,
    raw_names: HashSet<&'src str>,
}

#[derive(Clone, Copy)]
enum Known {
    Index(Integer),
    Fixed(FixedValue),
}

impl<'a, 'src> Indices<'a, 'src> {
    pub(super) fn scan(body: Node<'_>, source: &'src [u8], syntax: &'a Syntax<'src>) -> Self {
        let raw_names = descendants(body)
            .filter(|node| node.kind() == "identifier")
            .filter_map(|node| node.utf8_text(source).ok()?.strip_prefix("r#"))
            .collect();
        let mut indices = Self {
            source,
            syntax,
            values: HashMap::new(),
            raw_names,
        };
        // The lexical resolver hides the new binding while its initializer is evaluated.
        for declaration in descendants(body)
            .filter(|node| node.kind() == "let_declaration" && in_body(*node, body))
        {
            if let Some((binding, value)) = indices.initializer(declaration) {
                indices.values.insert(binding, value);
            }
        }
        indices
    }

    pub(super) fn value(&self, node: Node<'_>) -> Option<usize> {
        self.evaluate(node, MAX_EXPRESSION_DEPTH)?.index()
    }

    fn evaluate(&self, node: Node<'_>, remaining: u8) -> Option<Integer> {
        let value = element_access::ungroup(node);
        match value.kind() {
            "identifier" => match self.binding_value(value)? {
                Known::Index(integer) => Some(integer),
                Known::Fixed(_) => None,
            },
            "integer_literal" => integer::literal(value, self.source),
            _ => self.evaluate_operation(value, remaining.checked_sub(1)?),
        }
    }

    fn evaluate_operation(&self, value: Node<'_>, remaining: u8) -> Option<Integer> {
        match value.kind() {
            "binary_expression" => self.binary(value, remaining),
            "unary_expression"
                if value
                    .child(0)
                    .is_some_and(|operator| operator.kind() == "!") =>
            {
                self.evaluate(children(value).next()?, remaining)?
                    .complement()
            }
            "type_cast_expression" => self.usize_cast(value, remaining),
            _ => None,
        }
    }

    fn binary(&self, value: Node<'_>, remaining: u8) -> Option<Integer> {
        let operator = value.child_by_field_name("operator")?;
        let left = self.evaluate(value.child_by_field_name("left")?, remaining)?;
        let right = self.evaluate(value.child_by_field_name("right")?, remaining)?;
        left.binary(operator.kind(), right)
    }

    fn usize_cast(&self, cast: Node<'_>, remaining: u8) -> Option<Integer> {
        if self.cast_type(cast)? != "usize" {
            return None;
        }
        Integer::from_usize_cast(self.cast_operand(cast, remaining)?)
    }

    fn cast_type(&self, cast: Node<'_>) -> Option<&str> {
        let ty = cast.child_by_field_name("type")?;
        self.syntax
            .rust_primitive_unshadowed(ty, self.source)
            .then_some(())?;
        ty.utf8_text(self.source).ok()
    }

    fn fixed_cast(&self, cast: Node<'_>, remaining: u8) -> Option<FixedValue> {
        let ty = FixedType::parse(self.cast_type(cast)?)?;
        Some(ty.apply(self.cast_operand(cast, remaining.checked_sub(1)?)?))
    }

    fn cast_operand(&self, cast: Node<'_>, remaining: u8) -> Option<FixedValue> {
        let value = element_access::ungroup(cast.child_by_field_name("value")?);
        match value.kind() {
            "identifier" => match self.binding_value(value)? {
                Known::Fixed(value) => Some(value),
                Known::Index(value) => value.cast_input(false),
            },
            "integer_literal" => integer::literal(value, self.source)?.cast_input(true),
            "unary_expression" => self.negative_literal(value, true),
            "type_cast_expression" => self
                .fixed_cast(value, remaining)
                .or_else(|| self.evaluate(value, remaining)?.cast_input(false)),
            _ => None,
        }
    }

    fn negative_literal(&self, value: Node<'_>, direct: bool) -> Option<FixedValue> {
        if value.child(0)?.kind() != "-" {
            return None;
        }
        let operand = element_access::ungroup(children(value).next()?);
        if operand.kind() != "integer_literal" {
            return None;
        }
        fixed_cast::negative_literal(operand.utf8_text(self.source).ok()?, direct)
    }

    fn binding_value(&self, value: Node<'_>) -> Option<Known> {
        let name = value.utf8_text(self.source).ok()?;
        if name.starts_with("r#") || self.raw_names.contains(name) {
            return None;
        }
        let at = value.start_byte();
        let binding = self.syntax.local_result_binding(name, at, false)?;
        let index = *self.values.get(&binding)?;
        if self.syntax.local_import_shadows(name, at)
            || may_shadow(value, name, binding, self.source)
        {
            return None;
        }
        Some(index)
    }

    fn initializer(&self, declaration: Node<'_>) -> Option<(usize, Known)> {
        let binding = element_access::immutable_let(declaration)?;
        if has_attributes(declaration) {
            return None;
        }
        let initializer = element_access::ungroup(declaration.child_by_field_name("value")?);
        let value = self.initializer_value(initializer)?;
        let Known::Index(index) = value else {
            return Some((binding.start_byte(), value));
        };
        let index = declaration
            .child_by_field_name("type")
            .filter(|ty| self.syntax.rust_primitive_unshadowed(*ty, self.source))
            .and_then(|ty| ty.utf8_text(self.source).ok())
            .map_or(index, |ty| index.with_annotation(ty));
        Some((binding.start_byte(), Known::Index(index)))
    }

    fn initializer_value(&self, value: Node<'_>) -> Option<Known> {
        match value.kind() {
            "identifier" => self.binding_value(value),
            "type_cast_expression" if self.cast_type(value)? != "usize" => self
                .fixed_cast(value, MAX_EXPRESSION_DEPTH)
                .map(Known::Fixed),
            "unary_expression"
                if value
                    .child(0)
                    .is_some_and(|operator| operator.kind() == "-") =>
            {
                self.negative_literal(value, false).map(Known::Fixed)
            }
            _ => self.evaluate(value, MAX_EXPRESSION_DEPTH).map(Known::Index),
        }
    }
}

fn has_attributes(declaration: Node<'_>) -> bool {
    std::iter::successors(declaration.prev_named_sibling(), Node::prev_named_sibling)
        .find(|node| !matches!(node.kind(), "line_comment" | "block_comment"))
        .is_some_and(|node| node.kind() == "attribute_item")
}

fn may_shadow(node: Node<'_>, name: &str, binding: usize, source: &[u8]) -> bool {
    for scope in
        std::iter::successors(node.parent(), Node::parent).filter(|node| node.kind() == "block")
    {
        let within_binding_scope = scope.byte_range().contains(&binding);
        // A macro in an inner block can introduce an item whose scope covers the entire block.
        let after_binding = within_binding_scope.then_some(binding..node.start_byte());
        if children(scope).any(|child| shadows_index(child, name, after_binding.as_ref(), source)) {
            return true;
        }
        if within_binding_scope {
            break;
        }
    }
    false
}

fn shadows_index(
    statement: Node<'_>,
    name: &str,
    after_binding: Option<&std::ops::Range<usize>>,
    source: &[u8],
) -> bool {
    match statement.kind() {
        "const_item" | "static_item" => statement
            .child_by_field_name("name")
            .is_some_and(|node| node.utf8_text(source) == Ok(name)),
        "macro_invocation" | "expression_statement"
            if after_binding.is_none_or(|range| range.contains(&statement.start_byte())) =>
        {
            statement.kind() == "macro_invocation"
                || children(statement)
                    .next()
                    .is_some_and(|node| node.kind() == "macro_invocation")
        }
        _ => false,
    }
}
