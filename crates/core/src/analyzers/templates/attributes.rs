use std::{collections::HashSet, ops::Range};

use autoreview_schema::AgentFinding;
use tree_sitter::{Node, Parser};

use super::{html, lex, mask_spans, Format};
use crate::analyzers::artifact_policy::{source_lines, Rule};

const UNQUOTED: Rule = Rule {
    id: "html-template-unquoted-dynamic-attribute",
    category: "security",
    subcategory: "output.html",
    tool: "autoreview-templates",
    title: "HTML template inserts dynamic output into an unquoted attribute",
    reference: "https://html.spec.whatwg.org/multipage/syntax.html#attributes-2",
    enabled_by: "HTML ERB, EJS, or Mustache templates",
};

const HREF: Rule = Rule {
    id: "html-template-direct-dynamic-href",
    title: "HTML template supplies the entire link destination from a dynamic value",
    reference:
        "https://html.spec.whatwg.org/multipage/links.html#links-created-by-a-and-area-elements",
    ..UNQUOTED
};

pub(in crate::analyzers) const RULES: [&Rule; 2] = [&UNQUOTED, &HREF];

pub(super) fn inspect(
    path: &str,
    source: &str,
    format: Format,
    tags: &lex::Tags<'_>,
    parser: &mut Parser,
    mut is_dynamic: impl FnMut(&str) -> bool,
) -> Vec<AgentFinding> {
    if tags.error.is_some() || tags.output.is_empty() || !source.contains('=') {
        return Vec::new();
    }
    let masked = masked_outputs(source, tags);
    let Some(tree) = parser.parse(&masked, None) else {
        return Vec::new();
    };
    let mut scan = Scan {
        path,
        source,
        format,
        is_dynamic: &mut is_dynamic,
        findings: Vec::new(),
    };
    let mut fragments = Vec::new();
    if matches!(format, Format::Mustache) {
        fragments = mustache_fragments(tree.root_node(), source, &masked, &tags.output);
    }
    scan.fragment(&tags.output, &masked, 0, tree.root_node());
    for fragment in fragments {
        let Some(tree) = parser.parse(&masked[fragment.clone()], None) else {
            continue;
        };
        let first = tags
            .output
            .partition_point(|output| output.span.start < fragment.start);
        let last = tags
            .output
            .partition_point(|output| output.span.end <= fragment.end);
        if let Some(outputs) = tags.output.get(first..last) {
            scan.fragment(
                outputs,
                &masked[fragment.clone()],
                fragment.start,
                tree.root_node(),
            );
        }
    }
    scan.findings
}

pub(super) fn masked_outputs(source: &str, tags: &lex::Tags<'_>) -> Vec<u8> {
    let mut masked = mask_spans(source, &tags.mask);
    for output in &tags.output {
        // Keep the original byte offsets while presenting each interpolation as one value.
        masked[output.span.clone()].fill(b'x');
    }
    masked
}

pub(super) fn whole_unquoted_output(
    root: Node<'_>,
    source: &str,
    masked: &[u8],
    tags: &lex::Tags<'_>,
    span: &Range<usize>,
) -> bool {
    let Some((attribute, value)) = attribute_at(root, span) else {
        return false;
    };
    let Some(tag) = attribute.parent() else {
        return false;
    };
    let (Some(key), Some(tag_name)) = (
        literal_name(attribute, "attribute_name", source, masked),
        literal_name(tag, "tag_name", source, masked),
    ) else {
        return false;
    };
    let tag_source = &source[tag.byte_range()];
    value.kind() == "attribute_value"
        && value.byte_range() == *span
        && !tag.has_error()
        && !matches!(tag_name.to_ascii_lowercase().as_str(), "script" | "style")
        && !tag_has_multiple_attributes(tag, key, source, masked)
        && !tag_source.contains("{%")
        && !tag_source.contains("{#")
        && !tag_source.contains("-}}")
        && !has_output_outside_values(root, tag, &tags.output, 0)
        && !opaque_html_scope(tag, source, masked)
}

pub(super) fn quoted_text_attribute<'source>(
    root: Node<'_>,
    source: &'source str,
    masked: &[u8],
    tags: &lex::Tags<'_>,
    span: &Range<usize>,
) -> Option<&'source str> {
    let (attribute, value) = attribute_at(root, span)?;
    let tag = attribute.parent()?;
    let key = literal_name(attribute, "attribute_name", source, masked)?;
    let name = literal_name(tag, "tag_name", source, masked)?;
    let value = value.byte_range();
    let quote = *source.as_bytes().get(value.start)?;
    if !matches!(quote, b'\'' | b'"')
        || source.as_bytes().get(value.end.checked_sub(1)?) != Some(&quote)
        || span.start <= value.start
        || span.end >= value.end
        || tag.has_error()
        || ["script", "style"].iter().any(|kind| kind.eq_ignore_ascii_case(name))
        || !["title", "aria-label", "placeholder", "alt"]
            .iter()
            .any(|attribute| attribute.eq_ignore_ascii_case(key))
        || tag_has_multiple_attributes(tag, key, source, masked)
        || has_output_outside_values(root, tag, &tags.output, 0)
        || opaque_html_scope(tag, source, masked)
        || tags.mask.iter().any(|mask| {
            let tag_span = tag.byte_range();
            mask.start < tag_span.end && tag_span.start < mask.end
                && !(value.start < mask.start && mask.end < value.end)
        })
    {
        return None;
    }
    Some(key)
}

pub(super) fn ordinary_text_output(
    root: Node<'_>,
    source: &str,
    masked: &[u8],
    span: &Range<usize>,
) -> bool {
    let Some(leaf) = root.named_descendant_for_byte_range(span.start, span.end) else {
        return false;
    };
    leaf.kind() == "text" && !opaque_html_scope(leaf, source, masked)
}

fn opaque_html_scope(node: Node<'_>, source: &str, masked: &[u8]) -> bool {
    raw_text_ancestor(node, source, masked)
        || std::iter::successors(node.parent(), Node::parent).any(|node| {
            if matches!(node.kind(), "script_element" | "style_element" | "comment") {
                return true;
            }
            html::start_tag(node).is_some_and(|tag| {
                literal_name(tag, "tag_name", source, masked).is_none_or(|name| {
                    matches!(
                        name.to_ascii_lowercase().as_str(),
                        "template" | "svg" | "math"
                    )
                })
            })
        })
}

struct Scan<'a> {
    path: &'a str,
    source: &'a str,
    format: Format,
    is_dynamic: &'a mut dyn FnMut(&str) -> bool,
    findings: Vec<AgentFinding>,
}

impl Scan<'_> {
    fn fragment(
        &mut self,
        outputs: &[lex::Output<'_>],
        masked: &[u8],
        offset: usize,
        root: Node<'_>,
    ) {
        let Some(original) = self.source.get(offset..offset + masked.len()) else {
            return;
        };
        let mut reported = HashSet::new();
        for output in outputs {
            let local = output.span.start - offset..output.span.end - offset;
            let Some((attribute, value)) = attribute_at(root, &local) else {
                continue;
            };
            if reported.contains(&attribute.start_byte()) {
                continue;
            }
            let Some(tag) = attribute.parent() else {
                continue;
            };
            let (Some(key), Some(tag_name)) = (
                literal_name(attribute, "attribute_name", original, masked),
                literal_name(tag, "tag_name", original, masked),
            ) else {
                continue;
            };
            if tag.has_error()
                || tag_has_multiple_attributes(tag, key, original, masked)
                || has_output_outside_values(root, tag, outputs, offset)
                || raw_text_ancestor(tag, original, masked)
            {
                continue;
            }
            let (rule, snippet, message) = if value.kind() == "attribute_value" {
                (
                    &UNQUOTED,
                    "interpolated unquoted attribute",
                    "Quote the entire attribute value and preserve escaping for dynamic data.",
                )
            } else if tag_name.eq_ignore_ascii_case("a")
                && key.eq_ignore_ascii_case("href")
                && whole_quoted_value(value, &local, original)
                && simple_reference(output.expression, self.format)
            {
                (
                &HREF,
                "entire dynamic href",
                "Build the link from a trusted route or validate the complete URL before rendering it.",
            )
            } else {
                continue;
            };
            if (self.is_dynamic)(output.expression) {
                reported.insert(attribute.start_byte());
                self.findings.push(rule.finding(
                    self.path,
                    source_lines(self.source, &output.span),
                    snippet,
                    message.into(),
                ));
            }
        }
    }
}

fn attribute_at<'tree>(
    root: Node<'tree>,
    span: &Range<usize>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let leaf = root.named_descendant_for_byte_range(span.start, span.end)?;
    let value = std::iter::successors(Some(leaf), Node::parent)
        .find(|node| matches!(node.kind(), "quoted_attribute_value" | "attribute_value"))?;
    let parent = value.parent()?;
    let (value, attribute) = if parent.kind() == "quoted_attribute_value" {
        (parent, parent.parent()?)
    } else {
        (value, parent)
    };
    let tag = attribute.parent()?;
    (attribute.kind() == "attribute"
        && matches!(tag.kind(), "start_tag" | "self_closing_tag")
        && value.start_byte() <= span.start
        && span.end <= value.end_byte())
    .then_some((attribute, value))
}

fn literal_name<'source>(
    node: Node<'_>,
    kind: &str,
    original: &'source str,
    masked: &[u8],
) -> Option<&'source str> {
    let name = html::child(node, kind)?;
    let span = name.byte_range();
    let original = original.get(span.clone())?;
    (masked.get(span)? == original.as_bytes()).then_some(original)
}

fn tag_has_multiple_attributes(tag: Node<'_>, key: &str, original: &str, masked: &[u8]) -> bool {
    html::children(tag)
        .filter(|attribute| {
            attribute.kind() == "attribute"
                && literal_name(*attribute, "attribute_name", original, masked)
                    .is_some_and(|name| name.eq_ignore_ascii_case(key))
        })
        .take(2)
        .count()
        > 1
}

fn has_output_outside_values(
    root: Node<'_>,
    tag: Node<'_>,
    outputs: &[lex::Output<'_>],
    offset: usize,
) -> bool {
    let first = outputs.partition_point(|output| output.span.end <= offset + tag.start_byte());
    outputs[first..]
        .iter()
        .take_while(|output| output.span.start < offset + tag.end_byte())
        .any(|output| {
            let (Some(start), Some(end)) = (
                output.span.start.checked_sub(offset),
                output.span.end.checked_sub(offset),
            ) else {
                return true;
            };
            attribute_at(root, &(start..end))
                .is_none_or(|(attribute, _)| attribute.parent() != Some(tag))
        })
}

fn raw_text_ancestor(tag: Node<'_>, original: &str, masked: &[u8]) -> bool {
    std::iter::successors(tag.parent(), Node::parent).any(|ancestor| {
        html::start_tag(ancestor)
            .and_then(|tag| literal_name(tag, "tag_name", original, masked))
            .is_some_and(|name| {
                [
                    "textarea",
                    "title",
                    "xmp",
                    "iframe",
                    "noembed",
                    "noframes",
                    "noscript",
                    "plaintext",
                ]
                .iter()
                .any(|raw| name.eq_ignore_ascii_case(raw))
            })
    })
}

fn whole_quoted_value(value: Node<'_>, output: &Range<usize>, source: &str) -> bool {
    let start = value.start_byte() + 1;
    let end = value.end_byte().saturating_sub(1);
    source.get(start..output.start).is_some_and(html_whitespace)
        && source.get(output.end..end).is_some_and(html_whitespace)
}

fn html_whitespace(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0c))
}

fn simple_reference(expression: &str, format: Format) -> bool {
    let expression = if matches!(format, Format::Erb) {
        expression.strip_prefix('@').unwrap_or(expression)
    } else {
        expression
    };
    expression.split('.').all(|segment| {
        let valid = |byte: u8| {
            byte.is_ascii_alphabetic()
                || byte == b'_'
                || (matches!(format, Format::Ejs) && byte == b'$')
        };
        let mut bytes = segment.bytes();
        bytes.next().is_some_and(valid) && bytes.all(|byte| valid(byte) || byte.is_ascii_digit())
    })
}

fn mustache_fragments(
    root: Node<'_>,
    original: &str,
    masked: &[u8],
    outputs: &[lex::Output<'_>],
) -> Vec<Range<usize>> {
    let mut fragments = Vec::new();
    let mut work = vec![root];
    while let Some(node) = work.pop() {
        if node.kind() != "script_element" {
            work.extend(html::children(node));
            continue;
        }
        let Some(tag) = html::start_tag(node) else {
            continue;
        };
        if tag.has_error()
            || raw_text_ancestor(tag, original, masked)
            || tag_has_multiple_attributes(tag, "type", original, masked)
            || has_output_outside_values(root, tag, outputs, 0)
            || html::attribute(tag, original, "src").is_some()
            || !html::attribute(tag, original, "type")
                .flatten()
                .is_some_and(|mime| {
                    mime.eq_ignore_ascii_case("x-tmpl-mustache")
                        || mime.eq_ignore_ascii_case("text/x-mustache-template")
                })
        {
            continue;
        }
        if let Some(text) = html::child(node, "raw_text") {
            fragments.push(text.byte_range());
        }
    }
    fragments
}
