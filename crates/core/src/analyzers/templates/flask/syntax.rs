use std::ops::Range;

use super::super::lex;

enum Block<'source> {
    Autoescape {
        disabled: bool,
        start: Range<usize>,
        output: Option<Range<usize>>,
    },
    Other(&'source str),
}

type Rendering = (Range<usize>, Range<usize>);

pub(super) struct Template<'source> {
    pub blocks: Vec<Rendering>,
    pub tags: lex::Tags<'source>,
    pub request_outputs: Vec<usize>,
    pub has_autoescape: bool,
}

pub(super) fn inspect(source: &str) -> Option<Template<'_>> {
    let mut scopes = Vec::new();
    let mut template = Template {
        blocks: Vec::new(),
        tags: lex::Tags::default(),
        request_outputs: Vec::new(),
        has_autoescape: false,
    };
    let mut cursor = 0;
    let mut raw = false;
    let mut request_scope = true;
    while let Some(start) = source[cursor..].find('{').map(|offset| cursor + offset) {
        cursor = start + 1;
        let (kind, ending) = match source.as_bytes().get(cursor) {
            Some(b'%') => (b'%', "%}"),
            Some(b'{') if !raw => (b'{', "}}"),
            Some(b'#') if !raw => (b'#', "#}"),
            _ => continue,
        };
        let content = cursor + 1;
        if raw {
            if let Some(end) = source[content..].find("%}").map(|offset| content + offset) {
                if tag_body(&source[content..end]) == "endraw" {
                    raw = false;
                    cursor = end + 2;
                    template.tags.mask.push(start..cursor);
                }
            }
            continue;
        }
        let remaining = &source[content..];
        let end = content
            + if kind == b'#' {
                remaining.find(ending)?
            } else {
                quoted_end(remaining, ending)?
            };
        cursor = end + 2;
        let body = tag_body(&source[content..end]);
        template.tags.mask.push(start..cursor);
        if kind == b'#' {
            continue;
        }
        if kind == b'{' {
            record_output(body, start..cursor, &mut scopes);
            if !opaque_output(&scopes) {
                template.request_outputs.push(template.tags.output.len());
            }
            template.tags.output.push(lex::Output {
                span: start..cursor,
                expression: body,
                raw: false,
            });
            continue;
        }
        let mut words = body.split_whitespace();
        let tag = words.next()?;
        template.has_autoescape |= tag == "autoescape";
        request_scope &= request_context_unchanged(tag, body);
        match tag {
            "raw" if words.next().is_none() => raw = true,
            "autoescape" => scopes.push(Block::Autoescape {
                disabled: matches!(words.next(), Some("false" | "False")) && words.next().is_none(),
                start: start..cursor,
                output: None,
            }),
            "endautoescape" if words.next().is_none() => {
                let Some(Block::Autoescape { start, output, .. }) = scopes.pop() else {
                    return None;
                };
                if let Some(output) = output {
                    template.blocks.push((start, output));
                }
            }
            "set" if body.contains('=') => {}
            tag if is_block(tag) => scopes.push(Block::Other(tag)),
            tag if tag.strip_prefix("end").is_some_and(is_block) => {
                let Some(Block::Other(open)) = scopes.pop() else {
                    return None;
                };
                if tag.strip_prefix("end") != Some(open) {
                    return None;
                }
            }
            "else" | "elif" | "include" | "extends" | "import" | "from" => {}
            _ => return None,
        }
    }
    if !request_scope {
        template.request_outputs.clear();
    }
    (!raw && scopes.is_empty()).then_some(template)
}

fn request_context_unchanged(tag: &str, body: &str) -> bool {
    // A branch can change the HTML context of output elsewhere in the template.
    if matches!(
        tag,
        "if" | "for" | "include" | "extends" | "import" | "from"
    ) {
        return false;
    }
    !matches!(tag, "set" | "with" | "macro" | "call")
        || !body
            .split(|ch: char| !ch.is_alphanumeric() && ch != '_')
            .any(|name| name == "request")
}

fn opaque_output(scopes: &[Block<'_>]) -> bool {
    scopes
        .iter()
        .any(|block| matches!(block, Block::Other("macro" | "filter" | "call" | "set")))
}

fn tag_body(body: &str) -> &str {
    let body = body.strip_prefix(['-', '+']).unwrap_or(body);
    body.strip_suffix(['-', '+']).unwrap_or(body).trim()
}

fn quoted_end(source: &str, ending: &str) -> Option<usize> {
    let mut quoted = None;
    let mut escaped = false;
    for (offset, ch) in source.char_indices() {
        if let Some(delimiter) = quoted {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == delimiter {
                quoted = None;
            }
        } else if source[offset..].starts_with(ending) {
            return Some(offset);
        } else if matches!(ch, '\'' | '"') {
            quoted = Some(ch);
        }
    }
    None
}

fn is_block(tag: &str) -> bool {
    matches!(
        tag,
        "if" | "for" | "with" | "block" | "macro" | "filter" | "call" | "set"
    )
}

fn record_output(body: &str, span: Range<usize>, scopes: &mut [Block<'_>]) {
    let mut pieces = body.split('|').map(str::trim);
    let is_variable = |value: &str| {
        !matches!(value, "true" | "false" | "none" | "True" | "False" | "None")
            && value.split('.').all(|part| {
                let mut chars = part.bytes();
                chars
                    .next()
                    .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == b'_')
                    && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == b'_')
            })
    };
    if !pieces.next().is_some_and(is_variable)
        || !pieces.all(|filter| filter == "safe")
        || opaque_output(scopes)
    {
        return;
    }
    if let Some(Block::Autoescape {
        disabled: true,
        output,
        ..
    }) = scopes
        .iter_mut()
        .rev()
        .find(|frame| matches!(frame, Block::Autoescape { .. }))
    {
        output.get_or_insert(span);
    }
}
