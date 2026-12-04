use std::{collections::BTreeMap, ops::Range};

use autoreview_schema::{AgentFinding, Location, Side};
use tree_sitter::Parser;

use super::{is_variable, quoted, quoted_segments, source_lines, Rule, Template, TOOL};
use crate::analyzers::templates::{attributes, lex};

pub(super) const RULE: Rule = Rule {
    id: "django-template-translation-attribute-unescaped",
    category: "security",
    subcategory: "output.html",
    tool: TOOL,
    title: "Django template inserts unescaped translated text into an HTML attribute",
    reference: "https://docs.djangoproject.com/en/5.2/topics/i18n/translation/#internationalization-in-template-code",
    enabled_by: "Django templates with explicit extensions and stock i18n tags",
};

type Aliases<'a> = BTreeMap<&'a str, Range<usize>>;

enum Frame<'a> {
    With(Aliases<'a>),
    Autoescape,
    ForceEscape,
}

pub(super) fn inspect(
    path: &str,
    source: &str,
    parser: &mut Parser,
    template: &Template<'_>,
) -> Vec<AgentFinding> {
    let mut aliases = Aliases::new();
    let mut frames = Vec::new();
    let mut stock = false;
    let mut tags = lex::Tags {
        mask: template.masks.clone(),
        ..Default::default()
    };
    let mut candidates = Vec::new();
    let mut tokens = template.active.iter().peekable();
    while let Some((kind, body, span)) = tokens.next() {
        let protected = frames
            .iter()
            .any(|frame| matches!(frame, Frame::ForceEscape));
        if *kind == b'{' {
            tags.output.push(output(body, span.clone()));
            if stock && !protected {
                if let Some(parts) = quoted_segments(body) {
                    if let Some((variable, filters)) = parts.split_first() {
                        if filters.iter().all(|filter| *filter == "escape") {
                            if let Some(origin) = aliases.get(variable) {
                                candidates.push((span.clone(), Some(origin.clone())));
                            }
                        }
                    }
                }
            }
            continue;
        }
        let mut words = body.split_whitespace();
        match words.next() {
            Some("load") if words.next() == Some("i18n") && words.next().is_none() => {
                stock = true;
            }
            Some(tag @ ("trans" | "translate")) if stock => {
                if let Some(alias) = translation_alias(body[tag.len()..].trim_start()) {
                    aliases.insert(alias, span.clone());
                } else {
                    // Dynamic forms may replace previously observed aliases.
                    aliases.clear();
                }
            }
            Some(tag @ ("blocktrans" | "blocktranslate")) if stock && words.next().is_none() => {
                let close = if tag == "blocktrans" {
                    "endblocktrans"
                } else {
                    "endblocktranslate"
                };
                let Some((b'%', closing, end)) =
                    tokens.next().filter(|(_, text, _)| *text == close)
                else {
                    break;
                };
                if *closing != close || source[span.end..end.start].trim().is_empty() {
                    continue;
                }
                let output_span = span.start..end.end;
                tags.output.push(output(body, output_span.clone()));
                if !protected {
                    candidates.push((output_span, None));
                }
            }
            Some("with") => frames.push(Frame::With(std::mem::take(&mut aliases))),
            Some("endwith") => {
                let Some(Frame::With(previous)) = frames.pop() else {
                    break;
                };
                aliases = previous;
            }
            Some("autoescape") => frames.push(Frame::Autoescape),
            Some("endautoescape") if matches!(frames.last(), Some(Frame::Autoescape)) => {
                frames.pop();
            }
            Some("filter") if words.next() == Some("force_escape") && words.next().is_none() => {
                frames.push(Frame::ForceEscape);
            }
            Some("endfilter") if matches!(frames.last(), Some(Frame::ForceEscape)) => {
                frames.pop();
            }
            // Unknown tags or control flow can change binding and rendered HTML structure.
            _ => break,
        }
    }

    if candidates.is_empty() {
        return Vec::new();
    }
    let masked = attributes::masked_outputs(source, &tags);
    let Some(tree) = parser.parse(&masked, None) else {
        return Vec::new();
    };
    candidates
        .into_iter()
        .filter_map(|(span, origin)| {
            let key = attributes::quoted_text_attribute(tree.root_node(), source, &masked, &tags, &span)?;
            let mut finding = RULE.finding(
                path,
                source_lines(source, &span),
                key,
                format!("Catalog text is inserted into the quoted {key} attribute. Use force_escape at the output boundary so the translated text stays inside the attribute."),
            );
            finding.related_locations = origin.map(|origin| {
                vec![Location {
                    path: path.into(),
                    range: source_lines(source, &origin),
                    snippet: "Literal translation assigned here".into(),
                    side: Side::New,
                }]
            });
            Some(finding)
        })
        .collect()
}

fn output(expression: &str, span: Range<usize>) -> lex::Output<'_> {
    lex::Output {
        expression,
        span,
        raw: true,
    }
}

fn translation_alias(expression: &str) -> Option<&str> {
    let mut chars = expression.char_indices();
    let (_, delimiter @ ('\'' | '"')) = chars.next()? else {
        return None;
    };
    let mut escaped = false;
    let literal_end = chars.find_map(|(index, character)| {
        if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == delimiter {
            return Some(index + 1);
        }
        None
    })?;
    let remainder = expression.get(literal_end..)?;
    if !remainder.starts_with(char::is_whitespace) {
        return None;
    }
    let remainder = remainder.trim_start().strip_prefix("as")?;
    if !remainder.starts_with(char::is_whitespace) {
        return None;
    }
    let (alias, suffix) = remainder
        .trim()
        .split_once(char::is_whitespace)
        .unwrap_or((remainder.trim(), ""));
    if !is_variable(alias) || alias.contains('.') {
        return None;
    }
    let suffix = suffix.trim();
    if suffix.is_empty() {
        return Some(alias);
    }
    let context = suffix.strip_prefix("context")?;
    (context.starts_with(char::is_whitespace) && quoted(context.trim())).then_some(alias)
}
