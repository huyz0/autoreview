use std::{collections::BTreeSet, ops::Range};

use autoreview_schema::AgentFinding;
use tree_sitter::{Node, Parser};

use super::super::html;
use super::{source_lines, Rule, Template, TOOL};

pub(super) const RULE: Rule = Rule {
    id: "django-template-post-form-without-csrf-token",
    category: "security",
    subcategory: "auth.csrf",
    tool: TOOL,
    title: "Django template POST form has no visible CSRF field",
    reference: "https://docs.djangoproject.com/en/5.2/howto/csrf/",
    enabled_by: "Django templates",
};

pub(super) fn inspect(
    path: &str,
    source: &str,
    parser: &mut Parser,
    template: &Template<'_>,
) -> Vec<AgentFinding> {
    if !source
        .as_bytes()
        .windows(5)
        .any(|word| word.eq_ignore_ascii_case(b"<form"))
    {
        return Vec::new();
    }
    let mut masked = source.as_bytes().to_vec();
    for span in &template.masks {
        for byte in &mut masked[span.clone()] {
            if !matches!(*byte, b'\n' | b'\r') {
                *byte = b' ';
            }
        }
    }
    let Ok(masked) = String::from_utf8(masked) else {
        return Vec::new();
    };
    let Some(tree) = parser.parse(&masked, None) else {
        return Vec::new();
    };
    let root = tree.root_node();
    let mut pending = vec![root];
    let mut forms = Vec::new();
    let mut associated = BTreeSet::new();
    let mut has_base = false;
    while let Some(element) = pending.pop() {
        match element.kind() {
            "element" => {
                let Some(start) = html::start_tag(element) else {
                    continue;
                };
                if tag_name(start, &masked).is_some_and(inert_container) {
                    continue;
                }
                if tag_name(start, &masked).is_some_and(|name| name.eq_ignore_ascii_case("form")) {
                    forms.push((element, start));
                }
            }
            "start_tag" | "self_closing_tag" => {
                has_base |= tag_name(element, &masked)
                    .is_some_and(|name| name.eq_ignore_ascii_case("base"))
                    && html::attribute_node(element, &masked, "href").is_some();
                if let Some(id) = html::attribute(element, &masked, "form").flatten() {
                    associated.insert(id);
                }
            }
            _ => {}
        }
        pending.extend(html::children(element));
    }
    let mut findings = forms
        .into_iter()
        .filter(|(form, start)| {
            has_unprotected_post(*form, *start, &masked, template, has_base, &associated)
        })
        .map(|(_, start)| RULE.finding(
            path,
            source_lines(source, &start.byte_range()),
            "Django POST form",
            "Add the Django csrf_token tag inside this form when it submits to a CSRF-protected view.".into(),
        ))
        .collect::<Vec<_>>();
    findings.sort_by_key(|finding| finding.location.range.start_line);
    findings
}

fn has_unprotected_post(
    form: Node<'_>,
    start: Node<'_>,
    masked: &str,
    template: &Template<'_>,
    has_base: bool,
    associated: &BTreeSet<&str>,
) -> bool {
    let Some(end) = html::child(form, "end_tag")
        .filter(|tag| tag_name(*tag, masked).is_some_and(|name| name.eq_ignore_ascii_case("form")))
    else {
        return false;
    };
    let Some(Some(method)) = unique_attribute(start, masked, "method") else {
        return false;
    };
    if start.has_error() || !method.eq_ignore_ascii_case("post") {
        return false;
    }
    let Some(action) = unique_attribute(start, masked, "action") else {
        return false;
    };
    let Some(id) = unique_attribute(start, masked, "id") else {
        return false;
    };
    if id.is_some_and(|id| associated.contains(id))
        || action.is_some_and(|action| !action.is_empty() && (has_base || !local_action(action)))
        || ["onsubmit", "hx-post", "hx-boost"]
            .iter()
            .any(|name| html::attribute_node(start, masked, name).is_some())
    {
        return false;
    }

    let mut inert = Vec::new();
    let mut pending: Vec<_> = html::children(form).collect();
    while let Some(part) = pending.pop() {
        match part.kind() {
            "comment" if masked[part.byte_range()].ends_with("-->") => {
                inert.push(part.byte_range())
            }
            "script_element" => return false,
            "ERROR" | "erroneous_end_tag" => {
                // Browsers ignore a stray closing tag for the void input element.
                if !masked[part.byte_range()]
                    .trim()
                    .eq_ignore_ascii_case("</input>")
                {
                    return false;
                }
            }
            "element" => {
                if let Some(tag) = html::start_tag(part) {
                    if tag_name(tag, masked).is_some_and(inert_container) {
                        inert.push(part.byte_range());
                        continue;
                    }
                    if tag_name(tag, masked)
                        .is_some_and(|name| name.eq_ignore_ascii_case("fieldset"))
                        && html::attribute_node(tag, masked, "disabled").is_some()
                    {
                        return false;
                    }
                }
                pending.extend(html::children(part));
            }
            "start_tag" | "self_closing_tag" if part != start => {
                if tag_name(part, masked).is_some_and(|name| name.eq_ignore_ascii_case("form"))
                    || ["formmethod", "formaction", "form"]
                        .iter()
                        .any(|name| html::attribute_node(part, masked, name).is_some())
                    || has_manual_token(part, masked)
                {
                    return false;
                }
            }
            _ => pending.extend(html::children(part)),
        }
    }

    // Live template expressions or tags can supply a field or change how the
    // form submits. Only an ordinary HTML body establishes a missing field.
    let from = template
        .active
        .partition_point(|(_, _, span)| span.end <= start.start_byte());
    !template.active[from..]
        .iter()
        .take_while(|(_, _, span)| span.start < end.end_byte())
        .any(|(kind, body, span)| {
            *kind != b'%' || *body != "csrf_token" || !inside_ranges(span, &inert)
        })
}

fn local_action(value: &str) -> bool {
    let value = value.trim();
    !value.starts_with("//")
        && !value.contains([':', '\\', '&', '{', '}'])
        && !value.bytes().any(|byte| byte.is_ascii_control())
}

fn inside_ranges(span: &Range<usize>, ranges: &[Range<usize>]) -> bool {
    ranges
        .iter()
        .any(|comment| comment.start <= span.start && span.end <= comment.end)
}

fn inert_container(tag: &str) -> bool {
    [
        "textarea", "title", "template", "iframe", "xmp", "noscript", "svg", "math",
    ]
    .iter()
    .any(|name| tag.eq_ignore_ascii_case(name))
}

fn tag_name<'s>(tag: Node<'_>, source: &'s str) -> Option<&'s str> {
    html::child(tag, "tag_name").map(|name| &source[name.byte_range()])
}

fn unique_attribute<'s>(tag: Node<'_>, source: &'s str, wanted: &str) -> Option<Option<&'s str>> {
    let mut attributes = html::children(tag)
        .filter(|child| child.kind() == "attribute")
        .filter(|part| {
            html::child(*part, "attribute_name")
                .is_some_and(|name| source[name.byte_range()].eq_ignore_ascii_case(wanted))
        });
    let Some(attribute) = attributes.next() else {
        return Some(None);
    };
    if attributes.next().is_some() {
        return None;
    }
    Some(Some(html::attribute_value(attribute, source).unwrap_or("")))
}

fn has_manual_token(tag: Node<'_>, source: &str) -> bool {
    tag_name(tag, source).is_some_and(|name| name.eq_ignore_ascii_case("input"))
        && html::attribute(tag, source, "name").flatten() == Some("csrfmiddlewaretoken")
        && html::attribute(tag, source, "type")
            .flatten()
            .is_some_and(|value| value.eq_ignore_ascii_case("hidden"))
        && html::attribute_node(tag, source, "disabled").is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_paired_local_post_forms_without_visible_or_opaque_fields_are_reported() {
        let source = r#"<form method="post"><input name="title"></form>
<form method="PUT"><input name="title"></form>
<form method="POST">{% csrf_token %}</form>
<form method="POST"><!-- {% csrf_token %} --></form>
<form method="POST">{% comment %}{% csrf_token %}{% endcomment %}</form>
<form method="POST">{% verbatim %}{% csrf_token %}{% endverbatim %}</form>
<form method="POST"><input type="hidden" name="csrfmiddlewaretoken"></form>
<form method="POST" action="//example.invalid/endpoint"></form>
<form method="POST" action="/save">{% include "fields.html" %}</form>
<form method="POST" action="{{ target }}"></form>
<form method="POST" method="GET"></form>
<template><form method="POST"></form></template>
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_html::LANGUAGE.into())
            .unwrap();
        let template = super::super::lex(source).unwrap();
        let findings = inspect("templates/page.html", source, &mut parser, &template);
        assert_eq!(
            findings
                .iter()
                .map(|finding| finding.location.range.start_line)
                .collect::<Vec<_>>(),
            [1, 4, 5, 6]
        );

        let ownership = r#"<base href="https://example.invalid/">
<form method="post" action="/save"></form>
<form method="post" action=""></form>
<form method="post" action=" "></form>
<form method="post" id="external-owner"></form>
<input type="hidden" name="csrfmiddlewaretoken" form="external-owner">
<textarea><form method="post"></form></textarea>
<form method="post"><!-- {% include "unknown.html" %} --></form>
<form method="post"><template><input type="hidden" name="csrfmiddlewaretoken"></template></form>
"#;
        let template = super::super::lex(ownership).unwrap();
        let findings = inspect("templates/page.html", ownership, &mut parser, &template);
        assert_eq!(
            findings
                .iter()
                .map(|finding| finding.location.range.start_line)
                .collect::<Vec<_>>(),
            [3, 9]
        );
    }
}
