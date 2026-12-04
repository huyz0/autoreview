use std::collections::HashSet;

use tree_sitter::Node;

use super::super::{children, descendants, text};
use super::package::File;

pub(super) fn expression(node: Node<'_>) -> Option<Node<'_>> {
    let mut node = node;
    while node.kind() == "parenthesized_expression" {
        node = single_child(node)?;
    }
    Some(node)
}

pub(super) fn single_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut children = children(node).filter(|child| !child.is_extra());
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

pub(super) fn package_string<'tree>(
    file: &'tree File,
    value: Node<'tree>,
    locals: &HashSet<&str>,
) -> Option<String> {
    scoped_string(file.root(), &file.source, value, locals)
}

pub(super) fn scoped_string(
    root: Node<'_>,
    source: &str,
    value: Node<'_>,
    locals: &HashSet<&str>,
) -> Option<String> {
    constant_string(root, source, value, Some(locals), 16)
}

fn constant_string(
    root: Node<'_>,
    source: &str,
    value: Node<'_>,
    locals: Option<&HashSet<&str>>,
    fuel: usize,
) -> Option<String> {
    let fuel = fuel.checked_sub(1)?;
    let value = expression(value)?;
    match value.kind() {
        "identifier" => {
            let name = text(value, source);
            if locals.is_some_and(|locals| locals.contains(name)) {
                return None;
            }
            constant_string(
                root,
                source,
                package_constant(root, source, name)?,
                None,
                fuel,
            )
        }
        "binary_expression" if value.child_by_field_name("operator")?.kind() == "+" => {
            let mut left = constant_string(
                root,
                source,
                value.child_by_field_name("left")?,
                locals,
                fuel,
            )?;
            let right = constant_string(
                root,
                source,
                value.child_by_field_name("right")?,
                locals,
                fuel,
            )?;
            if left.len().saturating_add(right.len()) > 4096 {
                return None;
            }
            left.push_str(&right);
            Some(left)
        }
        _ => string(value, source),
    }
}

pub(super) fn package_constant<'tree>(
    root: Node<'tree>,
    source: &str,
    name: &str,
) -> Option<Node<'tree>> {
    package_constant_with_type(root, source, name, |_| false)
}

pub(super) fn package_constant_with_type<'tree>(
    root: Node<'tree>,
    source: &str,
    name: &str,
    accepts_type: impl FnOnce(Node<'tree>) -> bool,
) -> Option<Node<'tree>> {
    let mut candidates = children(root)
        .filter(|node| node.kind() == "const_declaration")
        .flat_map(descendants)
        .filter(|node| node.kind() == "const_spec")
        .filter(|spec| {
            let mut cursor = spec.walk();
            let matches = spec
                .children_by_field_name("name", &mut cursor)
                .any(|candidate| text(candidate, source) == name);
            matches
        });
    let spec = candidates.next()?;
    if candidates.next().is_some() {
        return None;
    }
    let mut cursor = spec.walk();
    if spec.children_by_field_name("name", &mut cursor).count() != 1
        || spec
            .child_by_field_name("type")
            .is_some_and(|ty| !accepts_type(ty))
    {
        return None;
    }
    single_child(spec.child_by_field_name("value")?)
}

pub(super) fn string(node: Node<'_>, source: &str) -> Option<String> {
    let literal = text(node, source);
    match node.kind() {
        "raw_string_literal" => Some(
            literal
                .strip_prefix('`')?
                .strip_suffix('`')?
                .replace('\r', ""),
        ),
        "interpreted_string_literal" => unquote(literal.strip_prefix('"')?.strip_suffix('"')?),
        _ => None,
    }
}

fn unquote(literal: &str) -> Option<String> {
    let mut input = literal.bytes();
    let mut decoded = Vec::with_capacity(literal.len());
    while let Some(byte) = input.next() {
        if byte != b'\\' {
            decoded.push(byte);
            continue;
        }
        let escape = input.next()?;
        let byte = match escape {
            b'a' => 7,
            b'b' => 8,
            b'f' => 12,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 11,
            b'\\' | b'"' => escape,
            b'0'..=b'7' => {
                u8::try_from(u32::from(escape - b'0') * 64 + digits(&mut input, 2, 8)?).ok()?
            }
            b'x' => u8::try_from(digits(&mut input, 2, 16)?).ok()?,
            b'u' | b'U' => {
                let len = if escape == b'u' { 4 } else { 8 };
                let value = char::from_u32(digits(&mut input, len, 16)?)?;
                decoded.extend_from_slice(value.encode_utf8(&mut [0; 4]).as_bytes());
                continue;
            }
            _ => return None,
        };
        decoded.push(byte);
    }
    String::from_utf8(decoded).ok()
}

fn digits(input: &mut impl Iterator<Item = u8>, len: usize, radix: u32) -> Option<u32> {
    (0..len).try_fold(0, |number, _| {
        Some(number * radix + char::from(input.next()?).to_digit(radix)?)
    })
}
