use std::ops::Range;

pub(super) struct Output<'s> {
    pub span: Range<usize>,
    pub expression: &'s str,
    pub raw: bool,
}

#[derive(Default)]
pub(super) struct Tags<'s> {
    pub output: Vec<Output<'s>>,
    pub mask: Vec<Range<usize>>,
    pub error: Option<usize>,
}

pub(super) fn ejs(source: &str) -> Tags<'_> {
    let mut tags = Tags::default();
    let mut cursor = 0;
    while let Some(offset) = source[cursor..].find("<%") {
        let start = cursor + offset;
        let content = start + 2;
        let kind = source.as_bytes().get(content).copied();
        let skip = usize::from(matches!(kind, Some(b'=' | b'-' | b'#' | b'_' | b'%')));
        let Some(end) = source[content + skip..]
            .find("%>")
            .map(|offset| offset + content + skip)
        else {
            // <%% emits a literal opening delimiter and can stand alone.
            if kind != Some(b'%') {
                tags.error = Some(start);
            }
            break;
        };
        cursor = end + 2;
        tags.mask.push(start..cursor);
        if matches!(kind, Some(b'=' | b'-')) {
            let expression = source[content + skip..end]
                .strip_suffix(['-', '_'])
                .unwrap_or(&source[content + skip..end])
                .trim();
            if !expression.is_empty() {
                tags.output.push(Output {
                    span: start..cursor,
                    expression,
                    raw: kind == Some(b'-'),
                });
            }
        }
    }
    tags
}

pub(super) fn mustache(source: &str) -> Tags<'_> {
    let mut tags = Tags::default();
    let (mut open, mut close) = ("{{", "}}");
    let mut cursor = 0;
    while let Some(offset) = source[cursor..].find(open) {
        let start = cursor + offset;
        let content = start + open.len();
        let triple = source[content..].starts_with('{');
        let closing = if triple { &format!("}}{close}") } else { close };
        let offset = content + usize::from(triple);
        let Some(end) = source[offset..].find(closing).map(|at| offset + at) else {
            tags.error = Some(start);
            break;
        };
        cursor = end + closing.len();
        tags.mask.push(start..cursor);
        let tag = source[offset..end].trim();
        match tag.as_bytes().first() {
            Some(b'=') if !triple => {
                let mut pair = tag
                    .strip_prefix('=')
                    .and_then(|tag| tag.strip_suffix('='))
                    .into_iter()
                    .flat_map(str::split_whitespace);
                match (pair.next(), pair.next(), pair.next()) {
                    (Some(left), Some(right), None)
                        if !left.contains('=') && !right.contains('=') =>
                    {
                        (open, close) = (left, right);
                    }
                    _ => {
                        tags.error = Some(start);
                        break;
                    }
                }
            }
            Some(b'!' | b'#' | b'^' | b'/' | b'>' | b'<') if !triple => {}
            Some(_) => {
                let unescaped = tag.strip_prefix('&');
                tags.output.push(Output {
                    span: start..cursor,
                    expression: unescaped.unwrap_or(tag).trim(),
                    raw: triple || unescaped.is_some(),
                });
            }
            None => {}
        }
    }
    tags
}

pub(super) fn erb(source: &str) -> Tags<'_> {
    let mut tags = Tags::default();
    let mut cursor = 0;
    while let Some(offset) = source[cursor..].find("<%") {
        let start = cursor + offset;
        let content = start + 2;
        // <%% opens literal ERB text. It does not evaluate an expression.
        if source[content..].starts_with('%') {
            cursor = source[content + 1..]
                .find("%>")
                .map_or(content + 1, |offset| content + offset + 3);
            tags.mask.push(start..cursor);
            continue;
        }
        let Some(end) = source[content..].find("%>").map(|offset| offset + content) else {
            tags.error = Some(start);
            break;
        };
        cursor = end + 2;
        tags.mask.push(start..cursor);
        let Some(expression) = source[content..end].strip_prefix('=') else {
            continue;
        };
        let (raw, expression) = expression
            .strip_prefix('=')
            .map_or((false, expression), |expression| (true, expression));
        let expression = expression.strip_suffix('-').unwrap_or(expression).trim();
        if !expression.is_empty() {
            tags.output.push(Output {
                span: start..cursor,
                expression,
                raw,
            });
        }
    }
    tags
}
