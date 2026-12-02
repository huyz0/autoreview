use std::collections::BTreeMap;

use tree_sitter::Node;

use super::bindings::Bindings;
use super::{children, text, unparenthesized};

pub(super) enum Argument<'tree> {
    Omitted,
    Value(Node<'tree>),
}

pub(super) type Keywords<'source, 'tree> = BTreeMap<&'source str, Node<'tree>>;

pub(super) fn call_arguments<'source, 'tree>(
    source: &'source str,
    call: Node<'tree>,
) -> Option<(Vec<Node<'tree>>, Keywords<'source, 'tree>)> {
    if call.kind() != "call" {
        return None;
    }
    let arguments = call.child_by_field_name("arguments")?;
    if arguments.kind() != "argument_list" || arguments.has_error() {
        return None;
    }
    let mut positionals = Vec::new();
    let mut options = BTreeMap::new();
    for argument in children(arguments).filter(|node| !node.is_extra()) {
        match argument.kind() {
            "list_splat" | "dictionary_splat" => return None,
            "keyword_argument" => {
                let name = text(argument.child_by_field_name("name")?, source);
                if options
                    .insert(name, argument.child_by_field_name("value")?)
                    .is_some()
                {
                    return None;
                }
            }
            _ if options.is_empty() => positionals.push(argument),
            _ => return None,
        }
    }
    Some((positionals, options))
}

pub(super) fn plain_string<'file>(node: Node<'_>, source: &'file str) -> Option<&'file str> {
    let node = unparenthesized(node);
    if node.kind() != "string" {
        return None;
    }
    let mut pieces = children(node);
    let start = text(pieces.next()?, source);
    let part = pieces.next()?;
    (start.starts_with(['\'', '"', 'r', 'R', 'u', 'U'])
        && part.kind() == "string_content"
        && !text(part, source).contains('\\')
        && pieces.next()?.kind() == "string_end")
        .then(|| text(part, source))
}

pub(super) fn argument_at<'tree>(
    call: Node<'tree>,
    position: usize,
    keyword: &str,
    source: &str,
) -> Option<Argument<'tree>> {
    let args = call.child_by_field_name("arguments")?;
    if args.kind() != "argument_list" || args.has_error() {
        return None;
    }
    let mut value = None;
    let mut positional = 0;
    for arg in children(args).filter(|arg| !arg.is_extra()) {
        let candidate = match arg.kind() {
            // An unpacked argument can supply the value or make the call invalid.
            "list_splat" | "dictionary_splat" => return None,
            "keyword_argument" => {
                let name = arg.child_by_field_name("name")?;
                if text(name, source) != keyword {
                    continue;
                }
                arg.child_by_field_name("value")?
            }
            _ => {
                positional += 1;
                if positional - 1 != position {
                    continue;
                }
                arg
            }
        };
        if value.replace(candidate).is_some() {
            return None;
        }
    }
    Some(value.map_or(Argument::Omitted, Argument::Value))
}

pub(super) fn static_value<'tree>(
    bindings: &Bindings<'_, 'tree>,
    node: Node<'tree>,
) -> (Node<'tree>, Vec<Node<'tree>>) {
    let mut value = unparenthesized(node);
    let mut declarations = Vec::new();
    while let Some((initializer, declaration)) = bindings
        .value_with_module_scope(value)
        .or_else(|| bindings.preceding_assignment(value, value.end_byte()))
    {
        declarations.push(declaration);
        value = initializer;
    }
    (value, declarations)
}

pub(super) fn integer_literal(node: Node<'_>, source: &str) -> Option<u32> {
    if node.kind() != "integer" {
        return None;
    }
    let digits = text(node, source).replace('_', "");
    for (lower, upper, base) in [("0x", "0X", 16), ("0o", "0O", 8), ("0b", "0B", 2)] {
        if let Some(number) = digits
            .strip_prefix(lower)
            .or_else(|| digits.strip_prefix(upper))
        {
            return u32::from_str_radix(number, base).ok();
        }
    }
    digits.parse().ok()
}

pub(super) fn literal_has_content(node: Node<'_>, source: &str) -> Option<bool> {
    let node = unparenthesized(node);
    if node.kind() == "concatenated_string" {
        return children(node)
            .filter(|part| !part.is_extra())
            .try_fold(false, |any, part| {
                Some(literal_has_content(part, source)? || any)
            });
    }
    if node.kind() != "string" || node.has_error() {
        return None;
    }
    let mut parts = children(node);
    let start = text(parts.next()?, source);
    let prefix = start.split(['\'', '"']).next()?;
    if prefix.contains(['f', 'F', 't', 'T']) {
        return None;
    }
    let content = parts.next()?;
    match content.kind() {
        "string_end" => Some(false),
        "string_content" => Some(!text(content, source).is_empty()),
        _ => None,
    }
}
