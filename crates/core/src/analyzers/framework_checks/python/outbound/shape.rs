use std::collections::HashMap;

use tree_sitter::Node;

use super::super::arguments::{argument_at, static_value, Argument};
use super::super::{children, descendants, flask, strings, text, unparenthesized, PythonBindings};

mod mail;

pub(in crate::analyzers::framework_checks::python) use mail::message_url_operands;

enum Part<'tree> {
    Literal(String),
    Value(Node<'tree>),
}

pub(in crate::analyzers::framework_checks::python) fn controlled_redirect_target<'tree>(
    file: &PythonBindings<'_, 'tree>,
    url: Node<'tree>,
) -> bool {
    let mut parts = Vec::new();
    if segments(file, url, &mut parts, &mut 96).is_none() {
        return false;
    }
    let mut prefix = String::new();
    for part in parts {
        let Part::Literal(literal) = part else {
            break;
        };
        prefix.push_str(&literal);
    }
    if prefix.starts_with(['?', '#'])
        || prefix.strip_prefix('/').is_some_and(|rest| {
            rest.as_bytes()
                .first()
                .is_some_and(|first| first.is_ascii_alphanumeric() || b"-._~?#".contains(first))
        })
    {
        return true;
    }
    let Some((scheme, rest)) = prefix.split_once("://") else {
        return false;
    };
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) {
        return false;
    }
    let Some(end) = rest.find(['/', '?', '#']) else {
        return false;
    };
    let authority = &rest[..end];
    let host = if let Some((host, port)) = authority.split_once(':') {
        if port.parse::<u16>().is_err() {
            return false;
        }
        host
    } else {
        authority
    };
    !host.is_empty()
        && host.bytes().any(|byte| byte.is_ascii_alphanumeric())
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
}

#[derive(Default)]
pub(super) struct UrlOperands<'tree> {
    pub origin: Vec<Node<'tree>>,
    pub path: Vec<Node<'tree>>,
}

impl<'tree> UrlOperands<'tree> {
    fn unresolved(url: Node<'tree>) -> Self {
        Self {
            origin: vec![url],
            path: Vec::new(),
        }
    }
}

pub(super) fn url_operands<'tree>(
    file: &PythonBindings<'_, 'tree>,
    url: Node<'tree>,
    include_path: bool,
) -> UrlOperands<'tree> {
    let resolved = static_value(&file.bindings, url).0;
    if let Some(parts) = split_result(file, resolved, include_path) {
        return parts;
    }
    let mut parts = Vec::new();
    if segments(file, url, &mut parts, &mut 96).is_none() {
        return UrlOperands::unresolved(url);
    }
    let mut scheme = String::new();
    let mut authority = String::new();
    let mut inside_authority = false;
    let mut origin = Vec::new();
    let mut parts = parts.into_iter();
    while let Some(part) = parts.next() {
        let remainder = match part {
            Part::Literal(literal) if inside_authority => literal,
            Part::Literal(literal) => {
                scheme.push_str(&literal);
                let lower = scheme.trim_start().to_ascii_lowercase();
                if lower.starts_with("https://") || lower.starts_with("http://") {
                    inside_authority = true;
                    scheme
                        .trim_start()
                        .split_once("://")
                        .map(|(_, rest)| rest.to_owned())
                        .unwrap_or_default()
                } else if ["https://", "http://"]
                    .iter()
                    .any(|prefix| prefix.starts_with(&lower))
                {
                    continue;
                } else {
                    return UrlOperands::unresolved(url);
                }
            }
            Part::Value(value) if inside_authority => {
                origin.push(value);
                continue;
            }
            Part::Value(_) => return UrlOperands::unresolved(url),
        };
        if let Some(index) = remainder.find(['/', '?', '#']) {
            authority.push_str(&remainder[..index]);
            let path = if include_path
                && origin.is_empty()
                && known_authority(&authority)
                && remainder.as_bytes()[index] == b'/'
            {
                path_operands(
                    file,
                    std::iter::once(Part::Literal(remainder[index + 1..].into())).chain(parts),
                )
            } else {
                Vec::new()
            };
            return UrlOperands { origin, path };
        }
        authority.push_str(&remainder);
    }
    UrlOperands {
        origin,
        path: Vec::new(),
    }
}

fn known_authority(value: &str) -> bool {
    !value.is_empty()
        && !value.contains(['/', '?', '#', '\\'])
        && !value.chars().any(char::is_whitespace)
}

fn path_operands<'tree>(
    file: &PythonBindings<'_, 'tree>,
    parts: impl IntoIterator<Item = Part<'tree>>,
) -> Vec<Node<'tree>> {
    let mut result = Vec::new();
    let mut pending = Vec::new();
    let mut fixed = false;
    let mut flush = |protected: bool, operands: &mut Vec<Node<'tree>>| {
        result.extend(
            operands
                .drain(..)
                .filter(|value| !protected || !encoded_segment(file, *value)),
        );
    };
    for part in parts {
        match part {
            Part::Value(value) => pending.push(value),
            Part::Literal(value) => {
                for ch in value.chars() {
                    match ch {
                        '/' => {
                            flush(fixed, &mut pending);
                            fixed = false;
                        }
                        '?' | '#' => {
                            flush(fixed, &mut pending);
                            return result;
                        }
                        // Dot segments still matter after quoting. A known
                        // unreserved non-dot character rules out that shape.
                        'a'..='z' | 'A'..='Z' | '0'..='9' | '_' | '-' | '~' => fixed = true,
                        _ => {}
                    }
                }
            }
        }
    }
    flush(fixed, &mut pending);
    result
}

fn encoded_segment<'tree>(file: &PythonBindings<'_, 'tree>, value: Node<'tree>) -> bool {
    let value = static_value(&file.bindings, value).0;
    if value.kind() != "call"
        || !value
            .child_by_field_name("function")
            .and_then(|callee| flask::imported(file, callee))
            .is_some_and(|target| target.name == "urllib.parse.quote")
    {
        return false;
    }
    let Some(Argument::Value(safe)) = argument_at(value, 1, "safe", file.source) else {
        return false;
    };
    strings::format_template(file, static_value(&file.bindings, safe).0)
        .is_some_and(|value| value.is_empty())
}

fn segments<'tree>(
    file: &PythonBindings<'_, 'tree>,
    node: Node<'tree>,
    parts: &mut Vec<Part<'tree>>,
    fuel: &mut u8,
) -> Option<()> {
    *fuel = fuel.checked_sub(1)?;
    let original = unparenthesized(node);
    if let Some(writes) = append_writes(file, original) {
        for write in writes {
            segments(file, write, parts, fuel)?;
        }
        return Some(());
    }
    let value = static_value(&file.bindings, original).0;
    let mut found = match value.kind() {
        "string" | "concatenated_string" => string_parts(file, value),
        "binary_operator" => {
            let operator = value.child_by_field_name("operator")?;
            let left = value.child_by_field_name("left")?;
            let right = value.child_by_field_name("right")?;
            match operator.kind() {
                "+" => {
                    segments(file, left, parts, fuel)?;
                    return segments(file, right, parts, fuel);
                }
                "%" => percent_parts(file, left, right),
                _ => None,
            }
        }
        "call" => brace_parts(file, value),
        _ => None,
    }
    .unwrap_or_else(|| vec![Part::Value(original)]);
    parts.append(&mut found);
    Some(())
}

fn append_writes<'tree>(
    file: &PythonBindings<'_, 'tree>,
    reference: Node<'tree>,
) -> Option<Vec<Node<'tree>>> {
    if reference.kind() != "identifier" || file.bindings.redirected(reference) {
        return None;
    }
    // A straight-line append preserves the authority once a separator is fixed.
    let statement = std::iter::successors(Some(reference), Node::parent)
        .find(|node| node.parent().is_some_and(|parent| parent.kind() == "block"))?;
    let name = text(reference, file.source);
    let matches_name =
        |node: Node<'_>| node.kind() == "identifier" && text(node, file.source) == name;
    if descendants(statement).any(|node| node != reference && matches_name(node)) {
        return None;
    }
    let mut trailing = Vec::new();
    for previous in std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling)
    {
        if !descendants(previous).any(matches_name) {
            continue;
        }
        let expr = (previous.kind() == "expression_statement")
            .then(|| children(previous).find(|node| !node.is_extra()))??;
        if !expr.child_by_field_name("left").is_some_and(matches_name) {
            return None;
        }
        let value = expr.child_by_field_name("right")?;
        match expr.kind() {
            "augmented_assignment"
                if expr
                    .child_by_field_name("operator")
                    .is_some_and(|token| token.kind() == "+=") =>
            {
                trailing.push(value);
            }
            "assignment" if !trailing.is_empty() => {
                trailing.push(value);
                trailing.reverse();
                return Some(trailing);
            }
            _ => return None,
        }
    }
    None
}

fn string_parts<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
) -> Option<Vec<Part<'tree>>> {
    if let Some(decoded) = strings::format_template(file, value) {
        return Some(vec![Part::Literal(decoded)]);
    }
    if value.kind() == "concatenated_string" {
        return children(value).filter(|node| !node.is_extra()).try_fold(
            Vec::new(),
            |mut parts, child| {
                parts.extend(string_parts(file, child)?);
                Some(parts)
            },
        );
    }
    let mut parts = Vec::new();
    let mut formatted = false;
    for part in children(value).filter(|node| !node.is_extra()) {
        match part.kind() {
            "string_start" => {
                let prefix = text(part, file.source)
                    .split(['\'', '"'])
                    .next()?
                    .to_ascii_lowercase();
                if !matches!(prefix.as_str(), "f" | "fr" | "rf") {
                    return None;
                }
                formatted = true;
            }
            "string_content" => {
                let literal = text(part, file.source);
                if literal.contains('\\') {
                    return None;
                }
                parts.push(Part::Literal(literal.to_owned()));
            }
            "interpolation" => {
                let expression = unparenthesized(part.child_by_field_name("expression")?);
                let formatted = part.child_by_field_name("format_specifier").is_some()
                    || part.child_by_field_name("type_conversion").is_some();
                parts.push(Part::Value(if formatted { part } else { expression }));
            }
            "string_end" => {}
            _ => return None,
        }
    }
    formatted.then_some(parts)
}

fn brace_parts<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<Vec<Part<'tree>>> {
    let ("format", receiver) =
        flask::member(file, unparenthesized(call.child_by_field_name("function")?))?
    else {
        return None;
    };
    let source = strings::format_template(file, static_value(&file.bindings, receiver).0)?;
    let mut positional = Vec::new();
    let mut keyword = HashMap::new();
    for arg in children(call.child_by_field_name("arguments")?).filter(|node| !node.is_extra()) {
        match arg.kind() {
            "list_splat" | "dictionary_splat" => return None,
            "keyword_argument" => {
                let name = text(arg.child_by_field_name("name")?, file.source);
                if keyword
                    .insert(name, arg.child_by_field_name("value")?)
                    .is_some()
                {
                    return None;
                }
            }
            _ => positional.push(arg),
        }
    }
    let mut rest = source.as_str();
    let mut auto = None;
    let mut manual = false;
    let mut parts = Vec::new();
    while let Some(index) = rest.find(['{', '}']) {
        parts.push(Part::Literal(rest[..index].to_owned()));
        let brace = rest.as_bytes()[index];
        rest = &rest[index + 1..];
        if rest.as_bytes().first() == Some(&brace) {
            parts.push(Part::Literal(char::from(brace).to_string()));
            rest = &rest[1..];
            continue;
        }
        if brace != b'{' {
            return None;
        }
        let (field, after) = rest.split_once('}')?;
        rest = after;
        let name = if let Some((name, conversion)) = field.split_once('!') {
            if !matches!(conversion, "s" | "r" | "a") {
                return None;
            }
            name
        } else {
            field
        };
        let selected = match name {
            "" if !manual => {
                let next = auto.map_or(0, |index| index + 1);
                auto = Some(next);
                *positional.get(next)?
            }
            _ if name.bytes().all(|ch| ch.is_ascii_digit()) && !name.is_empty() => {
                if auto.is_some() {
                    return None;
                }
                manual = true;
                *positional.get(name.parse::<usize>().ok()?)?
            }
            _ => *keyword.get(name)?,
        };
        parts.push(Part::Value(unparenthesized(selected)));
    }
    parts.push(Part::Literal(rest.to_owned()));
    Some(parts)
}

fn percent_parts<'tree>(
    file: &PythonBindings<'_, 'tree>,
    left: Node<'tree>,
    right: Node<'tree>,
) -> Option<Vec<Part<'tree>>> {
    let source = strings::format_template(file, static_value(&file.bindings, left).0)?;
    let right = unparenthesized(right);
    let mut arguments = if right.kind() == "tuple" {
        children(right)
            .filter(|node| !node.is_extra())
            .collect::<Vec<_>>()
    } else {
        vec![right]
    }
    .into_iter();
    let mut rest = source.as_str();
    let mut parts = Vec::new();
    while let Some((literal, conversion)) = rest.split_once('%') {
        parts.push(Part::Literal(literal.to_owned()));
        match conversion.as_bytes().first()? {
            b'%' => parts.push(Part::Literal("%".into())),
            b's' | b'r' | b'a' => parts.push(Part::Value(unparenthesized(arguments.next()?))),
            _ => return None,
        }
        rest = &conversion[1..];
    }
    if arguments.next().is_some() {
        return None;
    }
    parts.push(Part::Literal(rest.to_owned()));
    Some(parts)
}

fn split_result<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    include_path: bool,
) -> Option<UrlOperands<'tree>> {
    if call.kind() != "call" {
        return None;
    }
    let target = flask::imported(file, call.child_by_field_name("function")?)?;
    let arity = match target.name.as_str() {
        "urllib.parse.urlunsplit" => 5,
        "urllib.parse.urlunparse" => 6,
        _ => return None,
    };
    let mut call_args =
        children(call.child_by_field_name("arguments")?).filter(|node| !node.is_extra());
    let original = call_args.next()?;
    if call_args.next().is_some() {
        return None;
    }
    let components = unparenthesized(original);
    if !matches!(components.kind(), "list" | "tuple") {
        return None;
    }
    let slots: Vec<_> = children(components)
        .filter(|node| !node.is_extra())
        .collect();
    if slots.len() != arity
        || slots
            .iter()
            .any(|part| matches!(part.kind(), "list_splat" | "dictionary_splat"))
    {
        return None;
    }
    // With a nonempty netloc, urllib inserts the path separator when needed.
    // An unresolved netloc might be empty, leaving the first path segment in
    // charge of the authority. Keep the conservative whole-URL flow then.
    let host = strings::format_template(file, static_value(&file.bindings, slots[1]).0)?;
    if !known_authority(&host) {
        return None;
    }
    let scheme = static_value(&file.bindings, slots[0]).0;
    let is_http = strings::format_template(file, scheme).is_some_and(|scheme| {
        ["http", "https"]
            .iter()
            .any(|expected| scheme.eq_ignore_ascii_case(expected))
    });
    let mut parts = Vec::new();
    let path = if include_path && is_http && segments(file, slots[2], &mut parts, &mut 96).is_some()
    {
        if arity == 6 {
            parts.push(Part::Literal(";".into()));
            segments(file, slots[3], &mut parts, &mut 96)?;
        }
        path_operands(file, parts)
    } else {
        Vec::new()
    };
    // Preserve the scheme operand across the argument's sequence fast path.
    Some(UrlOperands {
        origin: vec![unparenthesized(slots[0])],
        path,
    })
}
