use std::collections::HashSet;

use autoreview_dataflow::lower::python::CallModel;

use tree_sitter::Node;

use super::arguments::static_value;
use super::{children, text, unparenthesized, PythonBindings};

pub(super) const DYNAMIC: &str = "python.string.dynamic";

pub(super) fn dynamic<'tree>(file: &PythonBindings<'_, 'tree>, node: Node<'tree>) -> bool {
    match node.kind() {
        "string" => {
            is_string_literal(file, node)
                && children(node).any(|part| {
                    part.kind() == "interpolation"
                        && children(part)
                            .filter(|node| !node.is_extra())
                            .any(|value| !literal(value, 16))
                })
        }
        "binary_operator" => {
            let (Some(operator), Some(left), Some(right)) = (
                node.child_by_field_name("operator"),
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) else {
                return false;
            };
            match operator.kind() {
                "%" => string_value(file, left) && !literal(right, 16),
                "+" => {
                    (string_value(file, left) || string_value(file, right))
                        && !(literal(left, 16) && literal(right, 16))
                }
                _ => false,
            }
        }
        "call" => format_receiver(file, node).is_some_and(|receiver| {
            let ignored = unused_format_arguments(file, node).unwrap_or_default();
            string_value(file, receiver)
                && node.child_by_field_name("arguments").is_some_and(|args| {
                    children(args)
                        .filter(|argument| !argument.is_extra())
                        .enumerate()
                        .any(|(index, argument)| {
                            if ignored.contains(&index) {
                                return false;
                            }
                            let value = if argument.kind() == "keyword_argument" {
                                argument.child_by_field_name("value")
                            } else {
                                Some(argument)
                            };
                            value.is_some_and(|value| !literal(value, 16))
                        })
                })
        }),
        "augmented_assignment" => {
            let (Some(operator), Some(left), Some(right)) = (
                node.child_by_field_name("operator"),
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) else {
                return false;
            };
            operator.kind() == "+=" && !literal(right, 16) && has_string_seed(file, node, left)
        }
        _ => false,
    }
}

fn has_string_seed<'tree>(
    file: &PythonBindings<'_, 'tree>,
    assignment: Node<'tree>,
    lhs: Node<'tree>,
) -> bool {
    if lhs.kind() != "identifier" || file.bindings.redirected(lhs) {
        return false;
    }
    let name = text(lhs, file.source);
    let Some(statement) = assignment.parent() else {
        return false;
    };
    let mut previous = statement.prev_named_sibling();
    while let Some(statement) = previous {
        previous = statement.prev_named_sibling();
        if statement.is_extra() {
            continue;
        }
        if statement.kind() != "expression_statement" {
            return false;
        }
        let Some(expression) = children(statement).find(|child| !child.is_extra()) else {
            return false;
        };
        let Some(target) = expression.child_by_field_name("left") else {
            return false;
        };
        if target.kind() != "identifier" || text(target, file.source) != name {
            return false;
        }
        if expression.kind() == "assignment" {
            return expression
                .child_by_field_name("right")
                .is_some_and(|value| string_value(file, value));
        }
        if expression.kind() != "augmented_assignment"
            || expression
                .child_by_field_name("operator")
                .is_none_or(|operator| operator.kind() != "+=")
        {
            return false;
        }
    }
    false
}

fn format_receiver<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<Node<'tree>> {
    let callee = unparenthesized(call.child_by_field_name("function")?);
    let name = text(callee.child_by_field_name("attribute")?, file.source);
    if !matches!(name, "format" | "format_map") {
        return None;
    }
    callee.child_by_field_name("object")
}

fn is_string_literal(file: &PythonBindings<'_, '_>, node: Node<'_>) -> bool {
    children(node)
        .find(|part| part.kind() == "string_start")
        .and_then(|part| text(part, file.source).split(['\'', '"']).next())
        .is_some_and(|prefix| {
            matches!(
                prefix.to_ascii_lowercase().as_str(),
                "" | "r" | "u" | "f" | "fr" | "rf"
            )
        })
}

fn string_value<'tree>(file: &PythonBindings<'_, 'tree>, value: Node<'tree>) -> bool {
    let value = unparenthesized(value);
    if value.kind() == "string" {
        return is_string_literal(file, value);
    }
    let mut pending = vec![value];
    let mut visited = HashSet::new();
    while let Some(node) = pending.pop().map(unparenthesized) {
        if !visited.insert(node.id()) {
            continue;
        }
        match node.kind() {
            "string" if is_string_literal(file, node) => return true,
            "concatenated_string"
                if children(node)
                    .filter(|part| !part.is_extra())
                    .all(|part| is_string_literal(file, part)) =>
            {
                return true
            }
            "identifier" => pending.extend(
                file.bindings
                    .value_with_module_scope(node)
                    .map(|(initializer, _)| initializer),
            ),
            "call" => pending.extend(format_receiver(file, node)),
            "binary_operator" => match node
                .child_by_field_name("operator")
                .map(|operator| operator.kind())
            {
                Some("+") => {
                    pending.extend(node.child_by_field_name("right"));
                    pending.extend(node.child_by_field_name("left"));
                }
                Some("%") => pending.extend(node.child_by_field_name("left")),
                _ => {}
            },
            _ => {}
        }
    }
    false
}

fn literal(node: Node<'_>, depth: u8) -> bool {
    if depth == 0 {
        return false;
    }
    let node = unparenthesized(node);
    match node.kind() {
        "integer" | "float" | "none" | "true" | "false" | "type_conversion" => true,
        "string" => children(node).all(|part| part.kind() != "interpolation"),
        "concatenated_string"
        | "tuple"
        | "list"
        | "dictionary"
        | "pair"
        | "unary_operator"
        | "expression_list"
        | "format_specifier"
        | "format_expression" => children(node)
            .filter(|part| !part.is_extra())
            .all(|part| literal(part, depth - 1)),
        _ => false,
    }
}

const FORMAT: &str = "builtins.str.format";

pub(super) fn format_target<'t>(
    file: &PythonBindings<'_, 't>,
    callee: Node<'t>,
) -> Option<&'static str> {
    let callee = unparenthesized(callee);
    let expression = std::iter::successors(Some(callee), Node::parent)
        .take_while(|node| *node == callee || node.kind() == "parenthesized_expression")
        .last()?;
    let call = expression.parent().filter(|call| {
        call.kind() == "call" && call.child_by_field_name("function") == Some(expression)
    })?;
    unused_format_arguments(file, call).map(|_| FORMAT)
}

pub(super) fn format_model<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
    target: &str,
) -> Option<CallModel> {
    if target != FORMAT {
        return None;
    }
    Some(CallModel {
        bound_arguments: unused_format_arguments(file, call)?,
        result_from_receiver_and_unbound: true,
        ..CallModel::default()
    })
}

fn unused_format_arguments<'t>(
    file: &PythonBindings<'_, 't>,
    call: Node<'t>,
) -> Option<Vec<usize>> {
    let callee = unparenthesized(call.child_by_field_name("function")?);
    if text(callee.child_by_field_name("attribute")?, file.source) != "format" {
        return None;
    }
    let receiver = static_value(&file.bindings, callee.child_by_field_name("object")?).0;
    let template = format_template(file, receiver)?;
    let fields = format_fields(&template)?;
    let mut positional = 0;
    let mut named = HashSet::new();
    let mut ignored = Vec::new();
    let mut argc = 0;
    for (index, argument) in children(call.child_by_field_name("arguments")?)
        .filter(|node| !node.is_extra())
        .enumerate()
    {
        argc += 1;
        let used = match argument.kind() {
            "keyword_argument" => {
                let name = text(argument.child_by_field_name("name")?, file.source);
                named.insert(name);
                fields.keywords.contains(name)
            }
            "list_splat" | "dictionary_splat" => return None,
            _ => {
                let used = fields.positions.contains(&positional);
                positional += 1;
                used
            }
        };
        if !used {
            ignored.push(index);
        }
    }
    if fields.invalid
        || fields.positions.iter().any(|pos| *pos >= positional)
        || !fields.keywords.is_subset(&named)
    {
        return Some((0..argc).collect());
    }
    Some(ignored)
}

#[derive(Default)]
struct FormatFields<'s> {
    positions: HashSet<usize>,
    keywords: HashSet<&'s str>,
    invalid: bool,
}

fn format_fields(mut remaining: &str) -> Option<FormatFields<'_>> {
    let mut fields = FormatFields::default();
    let mut automatic = 0;
    let mut manual = false;
    while let Some(brace) = remaining.find(['{', '}']) {
        let start = remaining.as_bytes()[brace];
        remaining = &remaining[brace + 1..];
        if remaining.as_bytes().first() == Some(&start) {
            remaining = &remaining[1..];
            continue;
        }
        if start != b'{' {
            return None;
        }
        let (field, rest) = remaining.split_once('}')?;
        if field.contains('{') {
            return None;
        }
        remaining = rest;
        let (field_name, _) = field.split_once(':').unwrap_or((field, ""));
        let (name, conversion) = field_name.split_once('!').unwrap_or((field_name, ""));
        if field_name.contains('!') && !matches!(conversion, "s" | "r" | "a") {
            fields.invalid = true;
        }
        if name.is_empty() {
            if manual {
                return None;
            }
            fields.positions.insert(automatic);
            automatic += 1;
        } else if let Ok(position) = name.parse::<usize>() {
            if automatic != 0 {
                return None;
            }
            manual = true;
            fields.positions.insert(position);
        } else if name
            .bytes()
            .next()
            .is_some_and(|ch| ch == b'_' || ch.is_ascii_alphabetic())
            && name
                .bytes()
                .all(|ch| ch == b'_' || ch.is_ascii_alphanumeric())
        {
            fields.keywords.insert(name);
        } else {
            return None;
        }
    }
    Some(fields)
}

pub(super) fn format_template(file: &PythonBindings<'_, '_>, node: Node<'_>) -> Option<String> {
    let mut result = String::new();
    match node.kind() {
        "string" => decode_format_literal(text(node, file.source), &mut result)?,
        "concatenated_string" => {
            for part in children(node).filter(|part| !part.is_extra()) {
                if part.kind() != "string" {
                    return None;
                }
                decode_format_literal(text(part, file.source), &mut result)?;
            }
        }
        _ => return None,
    }
    Some(result)
}

fn decode_format_literal(raw: &str, result: &mut String) -> Option<()> {
    let (prefix, token) = raw.split_at(raw.find(['\'', '"'])?);
    if !matches!(prefix, "" | "u" | "U" | "r" | "R") {
        return None;
    }
    let bytes = token.as_bytes();
    let triple = bytes
        .get(..3)
        .is_some_and(|prefix| prefix.iter().all(|&byte| byte == bytes[0]));
    let quote = token.get(..if triple { 3 } else { 1 })?;
    let interior = token.strip_prefix(quote)?.strip_suffix(quote)?;
    if matches!(prefix, "r" | "R") {
        result.push_str(interior);
        return Some(());
    }
    let mut chars = interior.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            result.push(ch);
            continue;
        }
        let escaped = chars.next()?;
        let decoded = match escaped {
            '\\' | '\'' | '"' => escaped,
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'a' => '\x07',
            'b' => '\x08',
            'f' => '\x0c',
            'v' => '\x0b',
            '\n' => continue,
            '\r' if chars.next_if_eq(&'\n').is_some() => continue,
            'x' | 'u' | 'U' => {
                let width = match escaped {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                let mut code = 0;
                for _ in 0..width {
                    code = code * 16 + chars.next()?.to_digit(16)?;
                }
                char::from_u32(code)?
            }
            '0'..='7' => {
                let mut code = escaped.to_digit(8)?;
                for _ in 0..2 {
                    let Some(next) = chars.next_if(|ch| matches!(ch, '0'..='7')) else {
                        break;
                    };
                    code = code * 8 + next.to_digit(8)?;
                }
                char::from_u32(code)?
            }
            'N' => return None,
            other => {
                result.push('\\');
                other
            }
        };
        result.push(decoded);
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_format_fields_distinguish_escaped_and_consumed_arguments() {
        let mut template = String::new();
        decode_format_literal(r#""select \t {{fixed}} ""#, &mut template).unwrap();
        decode_format_literal(r#""\x7b1\x7d {key!s}""#, &mut template).unwrap();
        let fields = format_fields(&template).unwrap();
        assert_eq!(fields.positions, [1].into_iter().collect());
        assert_eq!(fields.keywords, ["key"].into_iter().collect());
        assert!(!fields.invalid);
        assert!(format_fields("{0!q}").unwrap().invalid);
    }
}
