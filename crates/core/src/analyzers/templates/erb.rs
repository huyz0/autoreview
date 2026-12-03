use std::ops::Range;

use autoreview_langsupport::{parser_for, Language};
use tree_sitter::{Node, Parser};

use super::{attributes, html, issue, lex, line_at, script_ranges, Format, Review};
use crate::analyzers::artifact_policy::{source_lines, Rule};

pub(in crate::analyzers) const UNESCAPED: Rule = Rule {
    id: "erb-template-unescaped-output",
    category: "security",
    subcategory: "output.html",
    tool: "autoreview-templates",
    title: "Rails ERB inserts dynamic output without HTML escaping",
    reference: "https://api.rubyonrails.org/classes/ActionView/Helpers/OutputSafetyHelper.html",
    enabled_by: "Rails HTML ERB templates",
};

pub(in crate::analyzers) const SCRIPT: Rule = Rule {
    id: "erb-template-output-in-inline-script",
    title: "Rails ERB inserts dynamic output into executable script",
    reference: "https://api.rubyonrails.org/classes/ERB/Util.html",
    ..UNESCAPED
};

pub(super) fn inspect(
    path: &str,
    source: &str,
    html_parser: &mut Parser,
    javascript: &mut Parser,
    ruby: &mut Option<Parser>,
    review: &mut Review,
) {
    let tags = lex::erb(source);
    if let Some(offset) = tags.error {
        review.coverage.push(issue(
            path,
            "parse_failed",
            Some(line_at(source, offset)),
            "Incomplete ERB tag",
        ));
    }
    if tags.output.is_empty() {
        return;
    }
    if ruby.is_none() {
        *ruby = parser_for(Language::Ruby);
    }
    let Some(ruby) = ruby else {
        review.coverage.push(issue(
            path,
            "parser_unavailable",
            None,
            "Could not load the Ruby grammar",
        ));
        return;
    };
    review.findings.extend(attributes::inspect(
        path,
        source,
        Format::Erb,
        &tags,
        html_parser,
        |expression| classify(ruby, expression).is_some_and(|kind| kind != OutputKind::Literal),
    ));
    let scripts = script_ranges(path, source, &tags.mask, html_parser, review);
    let mut script_index = 0;
    for output in &tags.output {
        while scripts
            .get(script_index)
            .is_some_and(|span| span.end <= output.span.start)
        {
            script_index += 1;
        }
        let script = scripts
            .get(script_index)
            .filter(|range| range.start <= output.span.start && output.span.end <= range.end);
        if script.is_none()
            && !output.raw
            && !["raw", "html_safe", "content_tag"]
                .iter()
                .any(|word| output.expression.contains(word))
        {
            continue;
        }
        let Some(kind) = classify(ruby, output.expression) else {
            if script.is_some() || output.raw {
                review.coverage.push(issue(
                    path,
                    "expression_parse_failed",
                    Some(line_at(source, output.span.start)),
                    "Could not parse this ERB output expression",
                ));
            }
            continue;
        };
        let (rule, snippet, message) = if let Some(script) = script {
            let position = match kind {
                OutputKind::Json | OutputKind::RawJson | OutputKind::JsString => {
                    script_position(source, script, &tags, output, javascript)
                }
                _ => None,
            };
            if kind == OutputKind::Literal
                || (kind == OutputKind::RawJson || kind == OutputKind::Json && output.raw)
                    && position == Some(ScriptPosition::Expression)
                || kind == OutputKind::JsString && position == Some(ScriptPosition::QuotedString)
            {
                continue;
            }
            (&SCRIPT, "ERB output inside script",
             "Keep dynamic values out of executable script or serialize them as data with escaping for the HTML script boundary.")
        } else if matches!(kind, OutputKind::Raw | OutputKind::RawJson)
            || output.raw && !matches!(kind, OutputKind::Literal | OutputKind::SanitizedHtml)
        {
            (&UNESCAPED, "unescaped ERB output",
             "Use normal escaped ERB output for text. When markup is intentional, apply an HTML sanitizer before rendering.")
        } else {
            continue;
        };
        review.findings.push(rule.finding(
            path,
            source_lines(source, &output.span),
            snippet,
            message.into(),
        ));
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum OutputKind {
    Literal,
    Escaped,
    Raw,
    SanitizedHtml,
    Json,
    RawJson,
    JsString,
}

fn classify(parser: &mut Parser, source: &str) -> Option<OutputKind> {
    let tree = parser.parse(source, None)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let value = unwrap(
        html::children(root)
            .filter(|node| !node.is_extra())
            .last()?,
    );
    if literal(value) {
        return Some(OutputKind::Literal);
    }
    if let Some(operand) = helper_operand(value, source, "raw").or_else(|| html_safe(value, source))
    {
        return Some(if literal(operand) {
            OutputKind::Literal
        } else if helper_operand(operand, source, "sanitize").is_some() {
            OutputKind::SanitizedHtml
        } else if json_escaped(operand, source) {
            OutputKind::RawJson
        } else {
            OutputKind::Raw
        });
    }
    if helper_operand(value, source, "sanitize").is_some() {
        return Some(OutputKind::SanitizedHtml);
    }
    if helper_operand(value, source, "j")
        .or_else(|| helper_operand(value, source, "escape_javascript"))
        .is_some()
    {
        return Some(OutputKind::JsString);
    }
    if json_escaped(value, source) {
        return Some(OutputKind::Json);
    }
    if helper_call(value, source, "content_tag") {
        let args: Vec<_> = arguments(value).collect();
        if args
            .get(3)
            .is_some_and(|flag| unwrap(*flag).kind() == "false")
            && args.get(1).is_some_and(|body| !literal(*body))
        {
            return Some(OutputKind::Raw);
        }
    }
    Some(OutputKind::Escaped)
}

fn ruby_text<'s>(node: Node<'_>, source: &'s str) -> &'s str {
    node.utf8_text(source.as_bytes()).unwrap_or("")
}

fn unwrap(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_statements" {
        let Some(value) = html::children(node).find(|child| !child.is_extra()) else {
            break;
        };
        node = value;
    }
    node
}

fn literal(node: Node<'_>) -> bool {
    let node = unwrap(node);
    matches!(node.kind(), "integer" | "float" | "nil" | "true" | "false")
        || (node.kind() == "string"
            && html::children(node).all(|part| part.kind() != "interpolation"))
}

fn helper_call(node: Node<'_>, source: &str, name: &str) -> bool {
    if node.kind() != "call"
        || node
            .child_by_field_name("method")
            .map(|method| ruby_text(method, source))
            != Some(name)
    {
        return false;
    }
    node.child_by_field_name("receiver").is_none_or(|receiver| {
        let receiver = ruby_text(receiver, source);
        receiver == "self"
            || name == "json_escape" && matches!(receiver, "ERB::Util" | "::ERB::Util")
    })
}

fn arguments(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    node.child_by_field_name("arguments")
        .into_iter()
        .flat_map(html::children)
        .filter(|part| !part.is_extra())
}

fn helper_operand<'t>(node: Node<'t>, source: &str, name: &str) -> Option<Node<'t>> {
    let node = unwrap(node);
    if !helper_call(node, source, name) {
        return None;
    }
    arguments(node).next().map(unwrap)
}

fn html_safe<'t>(node: Node<'t>, source: &str) -> Option<Node<'t>> {
    (node.kind() == "call"
        && node
            .child_by_field_name("method")
            .is_some_and(|method| ruby_text(method, source) == "html_safe"))
    .then(|| node.child_by_field_name("receiver").map(unwrap))
    .flatten()
}

fn json_escaped(node: Node<'_>, source: &str) -> bool {
    helper_operand(node, source, "json_escape").is_some_and(|operand| {
        operand.kind() == "call"
            && operand.child_by_field_name("receiver").is_some()
            && operand
                .child_by_field_name("method")
                .is_some_and(|method| ruby_text(method, source) == "to_json")
    })
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ScriptPosition {
    Expression,
    QuotedString,
}

fn script_position(
    source: &str,
    range: &Range<usize>,
    tags: &lex::Tags<'_>,
    output: &lex::Output<'_>,
    parser: &mut Parser,
) -> Option<ScriptPosition> {
    let mut masked = source.as_bytes()[range.clone()].to_vec();
    let mut outputs = tags.output.iter().peekable();
    for span in &tags.mask {
        if span.start < range.start || span.end > range.end {
            continue;
        }
        while outputs
            .peek()
            .is_some_and(|tag| tag.span.start < span.start)
        {
            outputs.next();
        }
        let replacement = if outputs.peek().is_some_and(|tag| &tag.span == span) {
            b'_'
        } else {
            b' '
        };
        for byte in &mut masked[span.start - range.start..span.end - range.start] {
            if !matches!(*byte, b'\r' | b'\n') {
                *byte = replacement;
            }
        }
    }
    let tree = parser.parse(&masked, None)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let offset = output.span.start - range.start;
    let value = root.named_descendant_for_byte_range(offset, offset + 1)?;
    for part in std::iter::successors(Some(value), |node| node.parent()) {
        match part.kind() {
            "string" => return Some(ScriptPosition::QuotedString),
            "comment" | "template_string" => return None,
            _ => {}
        }
    }
    (value.kind() == "identifier").then_some(ScriptPosition::Expression)
}
