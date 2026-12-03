use tree_sitter::{Node, Parser};

use super::{
    super::super::{children, descendants},
    segments, unparenthesized, Part, PythonBindings,
};

pub(in crate::analyzers::framework_checks::python) fn message_url_operands<'tree>(
    file: &PythonBindings<'_, 'tree>,
    body: Node<'tree>,
    html: bool,
    complete_url: impl Fn(Node<'tree>) -> bool,
) -> Vec<Node<'tree>> {
    let mut parts = Vec::new();
    if expand(file, body, &mut parts, &mut 96).is_none() {
        return Vec::new();
    }
    if html {
        links(parts)
            .into_iter()
            .flat_map(|attribute| origins(attribute, false, &complete_url))
            .collect()
    } else {
        origins(parts, true, &complete_url)
    }
}

fn expand<'tree>(
    file: &PythonBindings<'_, 'tree>,
    node: Node<'tree>,
    output: &mut Vec<Part<'tree>>,
    fuel: &mut u8,
) -> Option<()> {
    let node = unparenthesized(node);
    let mut parts = Vec::new();
    segments(file, node, &mut parts, fuel)?;
    for part in parts {
        match part {
            Part::Value(value) if value != node => expand(file, value, output, fuel)?,
            _ => output.push(part),
        }
    }
    Some(())
}

fn links(parts: Vec<Part<'_>>) -> Vec<Vec<Part<'_>>> {
    let mut source = String::new();
    let mut expressions = Vec::new();
    for part in parts {
        match part {
            Part::Literal(text) => source.push_str(&text),
            Part::Value(value) => {
                let start = source.len();
                source.push_str("autoreviewvalue");
                expressions.push((start..source.len(), value));
            }
        }
    }
    if expressions.is_empty() {
        return Vec::new();
    }
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_html::LANGUAGE.into())
        .is_err()
    {
        return Vec::new();
    }
    let Some(tree) = parser.parse(&source, None) else {
        return Vec::new();
    };
    descendants(tree.root_node())
        .filter_map(|node| href(node, &source))
        .map(|attribute| {
            let mut parts = Vec::new();
            let mut start = attribute.start_byte();
            let end = attribute.end_byte();
            for (range, value) in &expressions {
                if range.start < start || range.end > end {
                    continue;
                }
                parts.push(Part::Literal(source[start..range.start].to_owned()));
                parts.push(Part::Value(*value));
                start = range.end;
            }
            parts.push(Part::Literal(source[start..end].to_owned()));
            parts
        })
        .collect()
}

fn href<'tree>(node: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    if node.has_error() || !matches!(node.kind(), "start_tag" | "self_closing_tag") {
        return None;
    }
    let name = children(node).find(|part| part.kind() == "tag_name")?;
    if !["a", "area"]
        .iter()
        .any(|tag| source[name.byte_range()].eq_ignore_ascii_case(tag))
    {
        return None;
    }
    let attribute = children(node)
        .filter(|part| part.kind() == "attribute")
        .find(|part| {
            children(*part).any(|name| {
                name.kind() == "attribute_name"
                    && source[name.byte_range()].eq_ignore_ascii_case("href")
            })
        })?;
    let value = children(attribute)
        .find(|part| matches!(part.kind(), "attribute_value" | "quoted_attribute_value"))?;
    if value.kind() == "quoted_attribute_value" {
        children(value).find(|part| part.kind() == "attribute_value")
    } else {
        Some(value)
    }
}

fn origins<'tree>(
    parts: Vec<Part<'tree>>,
    plain: bool,
    complete_url: &impl Fn(Node<'tree>) -> bool,
) -> Vec<Node<'tree>> {
    let mut scan = LinkPosition {
        plain,
        in_url: false,
        authority: false,
        boundary: true,
        closer: None,
        pending: Vec::new(),
        found: Vec::new(),
    };
    let mut literal = String::new();
    for part in parts {
        match part {
            Part::Literal(text) => literal.push_str(&text),
            Part::Value(value) => {
                scan.advance(&literal);
                literal.clear();
                if scan.authority {
                    scan.pending.push(value);
                } else if !scan.in_url && scan.boundary && complete_url(value) {
                    scan.found.push(value);
                    scan.in_url = true;
                }
                scan.boundary = false;
            }
        }
    }
    scan.advance(&literal);
    scan.found.append(&mut scan.pending);
    scan.found
}

struct LinkPosition<'tree> {
    plain: bool,
    in_url: bool,
    authority: bool,
    boundary: bool,
    closer: Option<u8>,
    pending: Vec<Node<'tree>>,
    found: Vec<Node<'tree>>,
}

impl LinkPosition<'_> {
    fn advance(&mut self, literal: &str) {
        let mut input = literal.as_bytes();
        while let Some((&byte, rest)) = input.split_first() {
            if self.in_url {
                self.advance_url(byte);
            } else if self.boundary {
                if let Some(scheme) = http_scheme(input) {
                    self.in_url = true;
                    self.authority = true;
                    self.boundary = false;
                    input = &input[scheme..];
                    continue;
                }
            }
            if !self.in_url {
                self.boundary = if self.plain {
                    self.closer = match byte {
                        b'(' => Some(b')'),
                        b'[' => Some(b']'),
                        b'<' => Some(b'>'),
                        b'\'' | b'"' => Some(byte),
                        _ => None,
                    };
                    byte.is_ascii_whitespace() || self.closer.is_some()
                } else {
                    self.boundary && byte.is_ascii_whitespace()
                };
            }
            input = rest;
        }
    }

    fn advance_url(&mut self, byte: u8) {
        if self.plain
            && (byte.is_ascii_whitespace() || self.closer == Some(byte) || b"<>\"'".contains(&byte))
        {
            self.in_url = false;
            self.authority = false;
            self.found.append(&mut self.pending);
        } else if self.authority {
            match byte {
                b'@' => self.pending.clear(),
                b'/' | b'?' | b'#' | b'\\' => {
                    self.authority = false;
                    self.found.append(&mut self.pending);
                }
                _ => {}
            }
        }
    }
}

fn http_scheme(bytes: &[u8]) -> Option<usize> {
    [b"https://".as_slice(), b"http://"]
        .into_iter()
        .find(|prefix| {
            bytes
                .get(..prefix.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
        })
        .map(<[u8]>::len)
}
