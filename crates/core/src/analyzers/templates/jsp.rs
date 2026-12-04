use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

use autoreview_schema::AgentFinding;
use tree_sitter::{Node, Parser};

use super::{html, mask_spans, source_lines, Rule, TOOL};

const SPRING_URI: &str = "http://www.springframework.org/tags";

pub(super) const EL_UNESCAPED: Rule = Rule {
    id: "jsp-unescaped-request-parameter",
    category: "security",
    subcategory: "output.html",
    tool: TOOL,
    title: "JSP writes a request parameter without HTML escaping",
    reference: "https://jakarta.ee/specifications/pages/3.1/jakarta-server-pages-spec-3.1",
    enabled_by: "JSP templates",
};

pub(super) const SPRING_EVAL: Rule = Rule {
    id: "jsp-spring-eval-request-parameter",
    subcategory: "injection.expression",
    title: "Spring JSP eval parses request-derived expression text",
    reference: "https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/web/servlet/tags/EvalTag.html",
    ..EL_UNESCAPED
};

#[derive(Default)]
struct Jsp<'s> {
    masks: Vec<Range<usize>>,
    scripting: Vec<Range<usize>>,
    parameters: Vec<Range<usize>>,
    taglibs: BTreeMap<&'s str, Option<Taglib<'s>>>,
    el_ignored: bool,
    non_html_output: bool,
}

struct Taglib<'s> {
    uri: &'s str,
    end: usize,
}

pub(super) fn inspect(path: &str, source: &str, parser: &mut Parser) -> Vec<AgentFinding> {
    let Some(jsp) = lex(source) else {
        return Vec::new();
    };
    if jsp.el_ignored || jsp.parameters.is_empty() {
        return Vec::new();
    }
    let Ok(markup) = String::from_utf8(mask_spans(source, &jsp.masks)) else {
        return Vec::new();
    };
    let Some(tree) = parser.parse(&markup, None) else {
        return Vec::new();
    };
    let root = tree.root_node();
    let mut eval_tags = BTreeSet::new();
    let mut findings = Vec::new();
    for parameter in jsp.parameters {
        let Some(node) = root.named_descendant_for_byte_range(parameter.start, parameter.end)
        else {
            continue;
        };
        match context(node, &markup, &parameter, &jsp.taglibs) {
            Some(Output::Html) if !jsp.non_html_output => findings.push(EL_UNESCAPED.finding(
                path,
                source_lines(source, &parameter),
                "JSP request parameter expression",
                "Escape this request parameter for the surrounding HTML before rendering it. In ordinary text or a quoted text attribute, use JSTL c:out or the appropriate escaping function.".into(),
            )),
            Some(Output::Spring(tag)) if eval_tags.insert(tag.start_byte()) => {
                findings.push(SPRING_EVAL.finding(
                    path,
                    source_lines(source, &tag.byte_range()),
                    "Spring JSP eval expression",
                    "Keep the SpEL expression fixed and pass request values as data instead of including them in expression text.".into(),
                ));
            }
            _ => {}
        }
    }
    findings
}

fn lex(source: &str) -> Option<Jsp<'_>> {
    let mut jsp = Jsp::default();
    let mut cursor = 0;
    while let Some(start) = source[cursor..]
        .find(['<', '$'])
        .map(|offset| cursor + offset)
    {
        cursor = start + 1;
        let remaining = &source[start..];
        if let Some(comment) = remaining.strip_prefix("<%--") {
            cursor = start + 4 + comment.find("--%>")? + 4;
            jsp.masks.push(start..cursor);
        } else if let Some(code) = remaining.strip_prefix("<%") {
            let end = code.find("%>")?;
            cursor = start + 2 + end + 2;
            if let Some(directive) = code[..end].strip_prefix('@') {
                record_directive(directive, cursor, &mut jsp);
            } else {
                jsp.scripting.push(start..cursor);
            }
            jsp.masks.push(start..cursor);
        } else if let Some(expression) = remaining.strip_prefix("${") {
            if start
                .checked_sub(1)
                .is_some_and(|at| source.as_bytes()[at] == b'\\')
            {
                continue;
            }
            let end = expression.find('}')?;
            cursor = start + 2 + end + 1;
            let span = start..cursor;
            if request_parameter(expression[..end].trim()) {
                jsp.parameters.push(span.clone());
            }
            jsp.masks.push(span);
        }
    }
    Some(jsp)
}

pub(super) fn scripting_spans(source: &str) -> Option<Vec<Range<usize>>> {
    lex(source).map(|page| page.scripting)
}

fn record_directive<'s>(directive: &'s str, end: usize, jsp: &mut Jsp<'s>) {
    let directive = directive.trim();
    let Some((name, fields)) = directive.split_once(char::is_whitespace) else {
        return;
    };
    let Some(fields) = directive_fields(fields) else {
        return;
    };
    match name {
        "taglib" => {
            if let Some(&prefix) = fields.get("prefix") {
                let taglib = fields
                    .get("uri")
                    .filter(|_| !fields.contains_key("tagdir"))
                    .map(|uri| Taglib { uri, end });
                jsp.taglibs
                    .entry(prefix)
                    .and_modify(|binding| *binding = None)
                    .or_insert(taglib);
            }
        }
        "page" => {
            jsp.el_ignored |= fields
                .get("isELIgnored")
                .is_some_and(|value| value.eq_ignore_ascii_case("true"));
            jsp.non_html_output |= fields.get("contentType").is_some_and(|value| {
                let media_type = value.split(';').next().unwrap().trim();
                !["text/html", "application/xhtml+xml"]
                    .iter()
                    .any(|html| media_type.eq_ignore_ascii_case(html))
            });
        }
        _ => {}
    }
}

fn directive_fields(mut content: &str) -> Option<BTreeMap<&str, &str>> {
    let mut fields = BTreeMap::new();
    loop {
        content = content.trim_start();
        if content.is_empty() {
            return Some(fields);
        }
        let (name, value) = content.split_once('=')?;
        let name = name.trim_end();
        if name.is_empty() || name.contains(char::is_whitespace) {
            return None;
        }
        let value = value.trim_start();
        let delimiter = value.chars().next().filter(|ch| matches!(ch, '\'' | '"'))?;
        let (value, rest) = value[1..].split_once(delimiter)?;
        if fields.insert(name, value).is_some() {
            return None;
        }
        content = rest;
    }
}

fn request_parameter(expression: &str) -> bool {
    let Some(member) = expression.strip_prefix("param") else {
        return false;
    };
    let member = member.trim_start();
    if let Some(name) = member.strip_prefix('.') {
        return identifier(name.trim_start());
    }
    let Some(index) = member
        .strip_prefix('[')
        .and_then(|index| index.strip_suffix(']'))
    else {
        return false;
    };
    let index = index.trim();
    for quote in ['\'', '"'] {
        if let Some(name) = index
            .strip_prefix(quote)
            .and_then(|value| value.strip_suffix(quote))
        {
            return !name.is_empty()
                && name.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')
                });
        }
    }
    false
}

fn identifier(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

enum Output<'t> {
    Html,
    Spring(Node<'t>),
}

fn context<'t>(
    node: Node<'t>,
    markup: &str,
    parameter: &Range<usize>,
    taglibs: &BTreeMap<&str, Option<Taglib<'_>>>,
) -> Option<Output<'t>> {
    let mut attribute = None;
    for enclosing in std::iter::successors(Some(node), Node::parent) {
        match enclosing.kind() {
            "comment" | "script_element" | "style_element" | "ERROR" => return None,
            "attribute" => attribute = Some(enclosing),
            "start_tag" | "self_closing_tag" => {
                let field = attribute?;
                let quoted = html::child(field, "quoted_attribute_value")?;
                if quoted.start_byte() >= parameter.start || quoted.end_byte() <= parameter.end {
                    return None;
                }
                let field_name = html::child(field, "attribute_name")?;
                let field = &markup[field_name.byte_range()];
                let tag = tag_name(enclosing, markup)?;
                if let Some((prefix, name)) = tag.split_once(':') {
                    return (name == "eval"
                        && field == "expression"
                        && taglib_uri(taglibs, prefix, enclosing.start_byte())
                            == Some(SPRING_URI))
                    .then_some(Output::Spring(enclosing));
                }
                if !text_attribute(field) {
                    return None;
                }
            }
            "end_tag" => return None,
            "element" => {
                let start = html::start_tag(enclosing)?;
                let tag = tag_name(start, markup)?;
                if tag.contains(':') && !transparent_jstl(tag, start.start_byte(), taglibs)
                    || raw_text_tag(tag)
                {
                    return None;
                }
                if attribute.is_none() && parameter.start < start.end_byte() {
                    return None;
                }
            }
            _ => {}
        }
    }
    Some(Output::Html)
}

fn taglib_uri<'s>(
    taglibs: &BTreeMap<&str, Option<Taglib<'s>>>,
    prefix: &str,
    before: usize,
) -> Option<&'s str> {
    let binding = taglibs.get(prefix)?.as_ref()?;
    (binding.end <= before).then_some(binding.uri)
}

fn transparent_jstl(tag: &str, start: usize, taglibs: &BTreeMap<&str, Option<Taglib<'_>>>) -> bool {
    let Some((prefix, name)) = tag.split_once(':') else {
        return false;
    };
    matches!(name, "if" | "forEach")
        && matches!(
            taglib_uri(taglibs, prefix, start),
            Some("http://java.sun.com/jsp/jstl/core" | "jakarta.tags.core")
        )
}

fn tag_name<'s>(tag: Node<'_>, source: &'s str) -> Option<&'s str> {
    html::child(tag, "tag_name").map(|name| &source[name.byte_range()])
}

fn raw_text_tag(tag: &str) -> bool {
    [
        "textarea", "title", "template", "iframe", "xmp", "noscript", "svg", "math",
    ]
    .iter()
    .any(|name| tag.eq_ignore_ascii_case(name))
}

fn text_attribute(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        "value" | "title" | "alt" | "class" | "id" | "placeholder" | "content" | "name"
    ) || name.starts_with("aria-")
        || name.starts_with("data-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_raw_parameter_output_and_only_bound_spring_evaluation() {
        let source = r#"<%@ taglib prefix="sp" uri="http://www.springframework.org/tags" %>
<div title="${param.title}">${param['headline']}</div>
<input value="${fn:escapeXml(param.title)}" />
<c:out value="${param.title}" />
<sp:eval expression="'${param.title}'" />
<other:eval expression="${param.title}" />
<sp:eval expression="'fixed'" />
<%-- <sp:eval expression="${param.title}" /> --%>
<script>const title = "${param.title}";</script>
<input onclick="${param.title}" />
<p>\${param.title}</p>
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_html::LANGUAGE.into())
            .unwrap();
        let findings = inspect("view.jsp", source, &mut parser);
        let rows: Vec<_> = findings
            .iter()
            .map(|finding| {
                (
                    finding.source.rule_id.as_deref().unwrap(),
                    finding.location.range.start_line,
                )
            })
            .collect();
        assert_eq!(
            rows,
            [
                (EL_UNESCAPED.id, 2),
                (EL_UNESCAPED.id, 2),
                (SPRING_EVAL.id, 5)
            ]
        );
        let disabled = r#"<%@ page isELIgnored="true" %><p>${param.title}</p>"#;
        assert!(inspect("ignored.jsp", disabled, &mut parser).is_empty());
        let plain = r#"<%@ page contentType="text/plain; charset=UTF-8" %>${param.title}"#;
        assert!(inspect("plain.jsp", plain, &mut parser).is_empty());
        let wrapped = r#"<%@ taglib prefix="j" uri="jakarta.tags.core" %>
<j:if test="${show}">${param.title}</j:if>
<j:out value="${param.title}"/>
"#;
        assert_eq!(inspect("wrapped.jsp", wrapped, &mut parser).len(), 1);
        let late = r#"<sp:eval expression="${param.title}" />
<%@ taglib prefix="sp" uri="http://www.springframework.org/tags" %>
"#;
        assert!(inspect("late.jsp", late, &mut parser).is_empty());
    }
}
