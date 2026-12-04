mod csrf;
mod translation;

use std::{
    collections::BTreeMap,
    ops::Range,
    path::{Path, PathBuf},
};

use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::{AgentFinding, Location};

use super::{read_snapshot_file, source_lines, Rule, TOOL};

const AUTOESCAPE_DISABLED: Rule = Rule {
    id: "django-template-autoescape-block-disabled",
    category: "security",
    subcategory: "output.html",
    tool: TOOL,
    title: "Django template disables escaping around variable output",
    reference: "https://docs.djangoproject.com/en/5.2/ref/templates/builtins/#autoescape",
    enabled_by: "Django templates",
};
const DEBUG_TAG: Rule = Rule {
    id: "django-template-debug-tag",
    subcategory: "data-protection.disclosure",
    title: "Django template contains a debug tag",
    reference: "https://docs.djangoproject.com/en/5.2/ref/templates/builtins/#debug",
    ..AUTOESCAPE_DISABLED
};
const SAFESEQ_JOIN: Rule = Rule {
    id: "django-template-safeseq-join",
    title: "Django template joins elements marked safe",
    reference: "https://docs.djangoproject.com/en/5.2/ref/templates/builtins/#safeseq",
    ..AUTOESCAPE_DISABLED
};

pub(in crate::analyzers) const RULES: [&Rule; 5] = [
    &AUTOESCAPE_DISABLED, &DEBUG_TAG, &SAFESEQ_JOIN, &csrf::RULE, &translation::RULE,
];

pub(super) fn is_template(
    root: &Path,
    path: &Path,
    projects: &mut BTreeMap<PathBuf, bool>,
) -> bool {
    if matches!(
        path.extension().and_then(|ext| ext.to_str()),
        Some("django" | "djhtml")
    ) {
        return true;
    }
    path.ancestors().skip(1).any(|directory| {
        *projects.entry(directory.to_owned()).or_insert_with(|| {
            read_snapshot_file(root, &directory.join("manage.py"))
                .is_some_and(|source| is_manage_script(&source))
        })
    })
}

fn is_manage_script(source: &str) -> bool {
    let Some(tree) = parser_for(Language::Python).and_then(|mut parser| parser.parse(source, None))
    else {
        return false;
    };
    if tree.root_node().has_error() {
        return false;
    }
    let mut pending = vec![tree.root_node()];
    let mut django_import = false;
    let mut settings_selected = false;
    while let Some(node) = pending.pop() {
        let text = |part: tree_sitter::Node<'_>| &source[part.byte_range()];
        if node.kind() == "import_from_statement" {
            django_import |= node.child_by_field_name("module_name").map(text)
                == Some("django.core.management")
                && node
                    .children_by_field_name("name", &mut node.walk())
                    .any(|import| {
                        let name = if import.kind() == "aliased_import" {
                            import.child_by_field_name("name")
                        } else {
                            Some(import)
                        };
                        name.map(text) == Some("execute_from_command_line")
                    });
        } else if node.kind() == "call"
            && node.child_by_field_name("function").map(text) == Some("os.environ.setdefault")
        {
            settings_selected |= node
                .child_by_field_name("arguments")
                .and_then(|arguments| arguments.named_child(0))
                .map(text)
                .is_some_and(|name| {
                    matches!(
                        name,
                        "'DJANGO_SETTINGS_MODULE'" | "\"DJANGO_SETTINGS_MODULE\""
                    )
                });
        }
        if django_import && settings_selected {
            return true;
        }
        pending.extend(node.named_children(&mut node.walk()));
    }
    false
}

enum Frame<'s> {
    Autoescape {
        disabled: bool,
        start: Range<usize>,
        output: Option<Range<usize>>,
    },
    Filter {
        force_escape: bool,
    },
    Other(&'s str),
}

type Token<'s> = (u8, &'s str, Range<usize>);

#[derive(Default)]
struct Template<'s> {
    active: Vec<Token<'s>>,
    masks: Vec<Range<usize>>,
}

fn lex(source: &str) -> Option<Template<'_>> {
    let mut template = Template::default();
    let mut comment = None;
    let mut verbatim = None;
    for (kind, body, span) in tokens(source) {
        // Django handles verbatim while lexing, before the parser skips comments.
        if let Some(name) = verbatim {
            if kind == b'%' && body.strip_prefix("endverbatim") == Some(name) {
                if comment.is_none() {
                    template.masks.push(span);
                }
                verbatim = None;
            }
            continue;
        }
        if kind == b'%' && (body == "verbatim" || body.starts_with("verbatim ")) {
            verbatim = body.strip_prefix("verbatim");
            if comment.is_none() {
                template.masks.push(span);
            }
            continue;
        }
        if let Some(start) = comment {
            if kind == b'%' && body == "endcomment" {
                template.masks.push(start..span.end);
                comment = None;
            }
            continue;
        }
        if kind == b'%' && body.split_whitespace().next() == Some("comment") {
            comment = Some(span.start);
            continue;
        }
        template.masks.push(span.clone());
        if kind != b'#' {
            template.active.push((kind, body, span));
        }
    }
    (comment.is_none() && verbatim.is_none()).then_some(template)
}

pub(super) fn inspect(
    path: &str,
    source: &str,
    html: &mut tree_sitter::Parser,
) -> Vec<AgentFinding> {
    let Some(template) = lex(source) else {
        return Vec::new();
    };
    let Some(mut findings) = inspect_tags(path, source, &template.active) else {
        return Vec::new();
    };
    findings.extend(csrf::inspect(path, source, html, &template));
    if matches!(Path::new(path).extension().and_then(|ext| ext.to_str()), Some("django" | "djhtml")) {
        findings.extend(translation::inspect(path, source, html, &template));
    }
    findings
}

fn inspect_tags(path: &str, source: &str, active: &[Token<'_>]) -> Option<Vec<AgentFinding>> {
    let mut findings = Vec::new();
    let mut scopes = Vec::new();
    for (kind, body, span) in active.iter().cloned() {
        if kind == b'{' {
            inspect_variable(path, source, body, span, &mut scopes, &mut findings);
            continue;
        }
        if kind != b'%' {
            continue;
        }
        let mut words = body.split_whitespace();
        match words.next() {
            Some("debug") if words.next().is_none() => findings.push(DEBUG_TAG.finding(
                path,
                source_lines(source, &span),
                "Django debug tag",
                "When Django's DEBUG setting is enabled, this tag can put template context and module information into the response. Remove it from deployed templates.".into(),
            )),
            Some("filter") => {
                let filters = quoted_segments(&body["filter".len()..])?;
                if !filters.iter().all(|part| {
                    let name = part.split(':').next().unwrap().trim();
                    is_variable(name) && !name.contains('.') && !matches!(name, "escape" | "safe")
                }) {
                    return None;
                }
                scopes.push(Frame::Filter { force_escape: filters.last() == Some(&"force_escape") });
            }
            Some("endfilter") => {
                if !matches!(scopes.pop(), Some(Frame::Filter { .. })) {
                    return None;
                }
            }
            Some("autoescape") => {
                let Some(mode @ ("off" | "on")) = words.next() else {
                    return None;
                };
                if words.next().is_some() {
                    return None;
                }
                scopes.push(Frame::Autoescape {
                    disabled: mode == "off",
                    start: span,
                    output: None,
                });
            }
            Some("endautoescape") => {
                let Some(Frame::Autoescape { start, output, .. }) = scopes.pop() else {
                    return None;
                };
                if let Some(output) = output {
                    let mut finding = AUTOESCAPE_DISABLED.finding(
                        path,
                        source_lines(source, &start),
                        "Django autoescape off block",
                        "Keep HTML autoescaping enabled around variable output or escape the value explicitly.".into(),
                    );
                    finding.related_locations = Some(vec![Location {
                        range: source_lines(source, &output),
                        snippet: "Variable rendered in this block".into(),
                        ..finding.location.clone()
                    }]);
                    findings.push(finding);
                }
            }
            Some(tag) if is_common_block(tag) => scopes.push(Frame::Other(tag)),
            Some(tag) if tag.strip_prefix("end").is_some_and(is_common_block) => {
                let Frame::Other(open) = scopes.pop()? else {
                    return None;
                };
                if tag.strip_prefix("end") != Some(open) {
                    return None;
                }
            }
            _ => {}
        }
    }
    scopes.is_empty().then_some(findings)
}

fn is_common_block(tag: &str) -> bool {
    matches!(
        tag,
        "if" | "for" | "with" | "block" | "ifchanged" | "spaceless"
    )
}

fn inspect_variable(
    path: &str,
    source: &str,
    body: &str,
    span: Range<usize>,
    scopes: &mut [Frame<'_>],
    findings: &mut Vec<AgentFinding>,
) {
    let Some(parts) = quoted_segments(body) else {
        return;
    };
    if !is_variable(parts[0])
        || parts.len() > 1 && parts.last() == Some(&"force_escape")
        || scopes
            .iter()
            .any(|frame| matches!(frame, Frame::Filter { force_escape: true }))
    {
        return;
    }
    if let Some(Frame::Autoescape {
        disabled: true,
        output,
        ..
    }) = scopes
        .iter_mut()
        .rev()
        .find(|frame| matches!(frame, Frame::Autoescape { .. }))
    {
        output.get_or_insert_with(|| span.clone());
    }
    if let [_, "safeseq", join] = parts.as_slice() {
        if join.split_once(':').is_some_and(|(name, argument)| {
            name.trim() == "join" && (is_variable(argument.trim()) || quoted(argument.trim()))
        }) {
            findings.push(SAFESEQ_JOIN.finding(
                path,
                source_lines(source, &span),
                "Django safeseq join",
                "Remove safeseq for values that have not been deliberately sanitized as HTML. It marks each element safe before join renders the resulting string.".into(),
            ));
        }
    }
}

fn is_variable(value: &str) -> bool {
    !matches!(value, "True" | "False" | "None")
        && value.split('.').enumerate().all(|(index, word)| {
            let mut bytes = word.bytes();
            bytes.next().is_some_and(|first| {
                first.is_ascii_alphabetic() || index != 0 && first.is_ascii_digit()
            }) && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
}

fn quoted(value: &str) -> bool {
    let mut chars = value.char_indices();
    let Some((_, delimiter @ ('\'' | '"'))) = chars.next() else {
        return false;
    };
    let mut escaped = false;
    for (index, ch) in chars {
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == delimiter {
            return index + ch.len_utf8() == value.len();
        }
    }
    false
}

fn quoted_segments(value: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut quote = None;
    let mut escaped = false;
    let mut start = 0;
    for (index, ch) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if let Some(delimiter) = quote {
            if ch == delimiter {
                quote = None;
            } else if ch == '\\' {
                escaped = true;
            }
        } else if matches!(ch, '\'' | '"') {
            quote = Some(ch);
        } else if ch == '|' {
            parts.push(value[start..index].trim());
            start = index + 1;
        }
    }
    parts.push(value[start..].trim());
    (quote.is_none() && parts.iter().all(|part| !part.is_empty())).then_some(parts)
}

fn tokens(source: &str) -> Vec<Token<'_>> {
    let mut tokens = Vec::new();
    let mut offset = 0;
    for line in source.split_inclusive('\n') {
        let mut cursor = 0;
        let mut no_end = [false; 3];
        while let Some(start) = line[cursor..].find('{').map(|start| start + cursor) {
            cursor = start + 1;
            let (kind, end_token, index) = match line.as_bytes().get(cursor) {
                Some(b'%') => (b'%', "%}", 0),
                Some(b'{') => (b'{', "}}", 1),
                Some(b'#') => (b'#', "#}", 2),
                _ => continue,
            };
            if no_end[index] {
                continue;
            }
            let contents = cursor + 1;
            let Some(end) = line[contents..].find(end_token).map(|end| end + contents) else {
                no_end[index] = true;
                continue;
            };
            cursor = end + end_token.len();
            tokens.push((
                kind,
                line[contents..end].trim(),
                offset + start..offset + cursor,
            ));
        }
        offset += line.len();
    }
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inspect(path: &str, source: &str) -> Vec<AgentFinding> {
        lex(source)
            .and_then(|template| inspect_tags(path, source, &template.active))
            .unwrap_or_default()
    }

    #[test]
    fn applies_django_scopes_and_filter_boundaries() {
        let source = r#"{# {% debug %} #}
{% comment %}{% debug %}{% endcomment %}
{% verbatim example %}{% debug %}{% endverbatim example %}
{% autoescape off %}
    {% autoescape on %}{{ nested }}{% endautoescape %}
    {{ unsafe_value }}
{% endautoescape %}
{% autoescape off %}{{ safe|force_escape }}{% endautoescape %}
{% filter force_escape %}{{ values|safeseq|join:"," }}{% debug %}{% endfilter %}
{{ values|safeseq|join:"|" }}
{{ values|safeseq }}
{{ value|default:"safeseq|join:','" }}
{% comment %}{% endcomment ignored %}{% debug %}{% endcomment %}
{% comment %}{% verbatim %}{% endcomment %}{% debug %}{% endverbatim %}{% endcomment %}
{% autoescape off %}{{ force_escape }}{% endautoescape %}
{% autoescape off %}{{ rows.0 }}{% endautoescape %}
"#;
        let findings = inspect("templates/page.html", source);
        let hits = findings
            .iter()
            .map(|finding| {
                (
                    finding.source.rule_id.as_deref().unwrap(),
                    finding.location.range.start_line,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            hits,
            [
                (AUTOESCAPE_DISABLED.id, 4),
                (DEBUG_TAG.id, 9),
                (SAFESEQ_JOIN.id, 10),
                (AUTOESCAPE_DISABLED.id, 15),
                (AUTOESCAPE_DISABLED.id, 16),
            ]
        );
        assert_eq!(
            findings[0].related_locations.as_ref().unwrap()[0]
                .range
                .start_line,
            6
        );
        assert!(inspect(
            "broken.django",
            "{% autoescape off %}{{ value }}{% endfilter %}"
        )
        .is_empty());
        assert!(inspect("broken.django", "{% filter %}{% debug %}{% endfilter %}").is_empty());
        assert!(inspect(
            "broken.django",
            "{% if true %}{% autoescape off %}{{ value }}{% endif %}{% endautoescape %}"
        )
        .is_empty());
    }

    #[test]
    fn manager_evidence_ignores_comment_only_django_references() {
        assert!(is_manage_script(
            r#"
import os
from django.core.management import execute_from_command_line
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "service.settings")
"#
        ));
        assert!(!is_manage_script(
            r#"
# from django.core.management import execute_from_command_line
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "service.settings")
"#
        ));
    }
}
