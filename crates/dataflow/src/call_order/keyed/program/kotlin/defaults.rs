use tree_sitter::Node;

use crate::cfg::IdentityOperand;
use crate::lower::kotlin::if_branches;
use crate::lower::site::{children, identifier, name, operand};

const MAX_DEFAULT_DEPTH: usize = 16;

pub(in crate::call_order::keyed) enum DefaultArgument {
    Required,
    Value(DefaultValue),
    Unsupported,
}

pub(in crate::call_order::keyed) enum DefaultValue {
    Literal,
    Parameter(usize),
    Concat(Box<(DefaultValue, DefaultValue)>),
    Conditional(Box<(DefaultValue, DefaultValue)>),
    Template(Box<[DefaultValue]>),
    Call(String),
}

pub(super) fn parse_default(
    value: Node<'_>,
    source: &[u8],
    params: &[(&str, bool)],
) -> DefaultArgument {
    parse_value(value, source, params, MAX_DEFAULT_DEPTH)
        .map_or(DefaultArgument::Unsupported, |(value, _)| {
            DefaultArgument::Value(value)
        })
}

fn parse_value(
    value: Node<'_>,
    source: &[u8],
    params: &[(&str, bool)],
    depth: usize,
) -> Option<(DefaultValue, bool)> {
    let depth = depth.checked_sub(1)?;
    match value.kind() {
        "parenthesized_expression" => parse_value(value.named_child(0)?, source, params, depth),
        "binary_expression" => parse_concat(value, source, params, depth),
        "if_expression" => parse_conditional(value, source, params, depth),
        "string_literal" | "multiline_string_literal" => {
            parse_template(value, source, params, depth)
        }
        "call_expression" => {
            parse_call(value, source, params).map(|call| (DefaultValue::Call(call), false))
        }
        _ => parse_operand(value, source, params),
    }
}

fn parse_conditional(
    value: Node<'_>,
    source: &[u8],
    params: &[(&str, bool)],
    depth: usize,
) -> Option<(DefaultValue, bool)> {
    let condition = value
        .child_by_field_name("condition")?
        .utf8_text(source)
        .ok()?;
    let [consequent, alternative] = if_branches(value);
    let parse = |branch| parse_value(branch_expression(branch)?, source, params, depth);
    let consequent = parse(consequent?);
    let alternative = parse(alternative?);
    let is_string = matches!(consequent, Some((_, true))) && matches!(alternative, Some((_, true)));
    let value = match condition {
        "true" => consequent?.0,
        "false" => alternative?.0,
        _ => DefaultValue::Conditional(Box::new((consequent?.0, alternative?.0))),
    };
    Some((value, is_string))
}

fn branch_expression(branch: Node<'_>) -> Option<Node<'_>> {
    if branch.kind() != "block" {
        return Some(branch);
    }
    let mut statements = children(branch);
    let result = statements.next()?;
    statements.next().is_none().then_some(result)
}

fn parse_template(
    value: Node<'_>,
    source: &[u8],
    params: &[(&str, bool)],
    depth: usize,
) -> Option<(DefaultValue, bool)> {
    let mut interpolations = Vec::new();
    let mut parts = children(value).peekable();
    while let Some(part) = parts.next() {
        match part.kind() {
            "string_content" if part.utf8_text(source) == Ok("$") => {
                // The grammar can split quoted $name into a dollar token and a text token.
                let following = parts
                    .peek()
                    .filter(|next| {
                        next.kind() == "string_content" && next.start_byte() == part.end_byte()
                    })
                    .and_then(|next| next.utf8_text(source).ok())
                    .unwrap_or_default();
                interpolations.extend(short_interpolation(following, params)?);
            }
            "string_content" | "escape_sequence" => {}
            "interpolation" => {
                let expression = children(part).next()?;
                let (parsed, _) = parse_value(expression, source, params, depth)?;
                interpolations.push(parsed);
            }
            _ => return None,
        }
    }
    let parsed = if interpolations.is_empty() {
        DefaultValue::Literal
    } else {
        DefaultValue::Template(interpolations.into_boxed_slice())
    };
    Some((parsed, true))
}

fn short_interpolation(text: &str, params: &[(&str, bool)]) -> Option<Option<DefaultValue>> {
    let could_reference = text.chars().next().is_some_and(|ch| {
        ch.is_ascii_alphabetic() || matches!(ch, '_' | '`' | '{') || !ch.is_ascii()
    });
    if !could_reference {
        return Some(None);
    }
    let slot = params.iter().position(|(name, _)| {
        text.strip_prefix(*name).is_some_and(|rest| {
            rest.chars()
                .next()
                .is_none_or(|ch| ch.is_ascii() && !ch.is_ascii_alphanumeric() && ch != '_')
        })
    })?;
    Some(Some(DefaultValue::Parameter(slot)))
}

fn parse_concat(
    value: Node<'_>,
    source: &[u8],
    params: &[(&str, bool)],
    depth: usize,
) -> Option<(DefaultValue, bool)> {
    if value.child_by_field_name("operator")?.kind() != "+" {
        return None;
    }
    let (left, is_string) = parse_value(value.child_by_field_name("left")?, source, params, depth)?;
    // Other types can overload plus and return a value unrelated to the operands.
    if !is_string {
        return None;
    }
    let (right, _) = parse_value(value.child_by_field_name("right")?, source, params, depth)?;
    Some((DefaultValue::Concat(Box::new((left, right))), true))
}

fn parse_call(value: Node<'_>, source: &[u8], params: &[(&str, bool)]) -> Option<String> {
    let callee = value.named_child(0)?;
    if !identifier(callee)
        && !(callee.kind() == "navigation_expression" && children(callee).all(identifier))
    {
        return None;
    }
    let call = name(value, source)?;
    (!params.iter().any(|(parameter, _)| *parameter == call)).then_some(call)
}

fn parse_operand(
    value: Node<'_>,
    source: &[u8],
    params: &[(&str, bool)],
) -> Option<(DefaultValue, bool)> {
    match operand(value, source)? {
        IdentityOperand::Binding(name) if name == "null" => Some((DefaultValue::Literal, false)),
        IdentityOperand::Binding(name) => {
            params
                .iter()
                .enumerate()
                .find_map(|(slot, (param, is_string))| {
                    (*param == name).then_some((DefaultValue::Parameter(slot), *is_string))
                })
        }
        IdentityOperand::String(_) => Some((DefaultValue::Literal, true)),
        IdentityOperand::Integer(_) | IdentityOperand::Boolean(_) => {
            Some((DefaultValue::Literal, false))
        }
        _ => None,
    }
}
