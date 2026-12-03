use autoreview_schema::{AgentFinding, Location};
use tree_sitter::Parser;

use super::super::attributes;
use super::{source_lines, syntax::Template, Rule, TOOL, UNESCAPED_SUFFIX};

pub(in crate::analyzers) const SAFE: Rule = Rule {
    id: "flask-jinja-request-output-marked-safe",
    category: "security",
    subcategory: "output.html",
    tool: TOOL,
    title: "Flask Jinja marks a direct request parameter safe in HTML text",
    reference: "https://flask.palletsprojects.com/en/stable/templating/#controlling-autoescaping",
    enabled_by: "Conventional Flask render using the default request context",
};

pub(in crate::analyzers) const UNQUOTED: Rule = Rule {
    id: "flask-jinja-request-output-in-unquoted-attribute",
    title: "Flask Jinja renders a request parameter into an unquoted HTML attribute",
    reference: "https://flask.palletsprojects.com/en/stable/web-security/#cross-site-scripting-xss",
    ..SAFE
};

pub(super) fn findings(
    path: &str,
    source: &str,
    template: &Template<'_>,
    parser: &mut Parser,
    ownership: &[Location; 3],
    default_unescaped: bool,
) -> Vec<AgentFinding> {
    if template.request_outputs.is_empty()
        || !source.contains("request.args")
        || (default_unescaped && template.has_autoescape)
    {
        return Vec::new();
    }
    let masked = attributes::masked_outputs(source, &template.tags);
    let Some(tree) = parser.parse(&masked, None) else {
        return Vec::new();
    };
    let root = tree.root_node();
    if root.has_error() {
        return Vec::new();
    }
    template
        .request_outputs
        .iter()
        .filter_map(|index| {
            let output = &template.tags.output[*index];
            let (expression, filter) = output
                .expression
                .split_once('|')
                .map_or((output.expression, None), |(value, filter)| {
                    (value, Some(filter.trim()))
                });
            if !direct_request_lookup(expression.trim()) {
                return None;
            }
            let (rule, excerpt, message) = match filter {
                None if default_unescaped
                    && attributes::ordinary_text_output(root, source, &masked, &output.span) =>
                {
                    (
                        &UNESCAPED_SUFFIX,
                        "Request parameter rendered without default HTML autoescaping",
                        "Use an .html template filename or explicitly HTML-escape this output.",
                    )
                }
                Some("safe")
                    if !default_unescaped
                        && attributes::ordinary_text_output(
                            root,
                            source,
                            &masked,
                            &output.span,
                        ) =>
                {
                    (
                        &SAFE,
                        "Jinja marks a request parameter safe",
                        "Remove the safe filter so Jinja HTML-escapes the request parameter.",
                    )
                }
                None if !default_unescaped
                    && attributes::whole_unquoted_output(
                        root,
                        source,
                        &masked,
                        &template.tags,
                        &output.span,
                    ) =>
                {
                    (
                        &UNQUOTED,
                        "Jinja request parameter in an unquoted attribute",
                        "Quote the entire attribute value and keep Jinja escaping enabled.",
                    )
                }
                _ => return None,
            };
            let mut finding = rule.finding(
                path,
                source_lines(source, &output.span),
                excerpt,
                message.into(),
            );
            finding.related_locations = Some(ownership.to_vec());
            Some(finding)
        })
        .collect()
}

fn direct_request_lookup(expression: &str) -> bool {
    let Some(access) = expression.strip_prefix("request.args").map(str::trim_start) else {
        return false;
    };
    let key = if let Some(call) = access.strip_prefix(".get").map(str::trim_start) {
        call.strip_prefix('(')
            .and_then(|inside| inside.strip_suffix(')'))
    } else {
        access
            .strip_prefix('[')
            .and_then(|inside| inside.strip_suffix(']'))
    };
    key.map(str::trim).is_some_and(|value| {
        let key = value
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .or_else(|| {
                value
                    .strip_prefix('\'')
                    .and_then(|value| value.strip_suffix('\''))
            });
        key.is_some_and(|key| {
            !key.is_empty()
                && key
                    .bytes()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'_' | b'-'))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_request_output_only_in_proved_flask_and_html_contexts() {
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let active = "templates/active.html";
        let replaced = "templates/replaced.html";
        let shadowed = "templates/shadowed.html";
        std::fs::create_dir(root.join("templates")).unwrap();
        std::fs::write(
            root.join("app.py"),
            r#"from flask import Flask, render_template
app = Flask(__name__)
@app.get("/")
def active():
    return render_template("active.html")
@app.get("/replaced")
def replaced():
    return render_template("replaced.html", request={})
@app.get("/shadowed")
def shadowed():
    return render_template("shadowed.html")
"#,
        )
        .unwrap();
        let source = r#"<p>{{ request.args.get("display") | safe }}</p>
<input value={{ request.args["display"] }}>
<input value="{{ request.args["display"] }}">
<p>{{ request.args.get("display") | safe | escape }}</p>
<template><p>{{ request.args.get("display") | safe }}</p></template>
<input value={{ request.args["display"] }}{# removed #}suffix>
<input value={{ request.args["display"] -}} title="literal">
<{{ "textarea" }}>{{ request.args["display"] | safe }}</{{ "textarea" }}>
"#;
        std::fs::write(root.join(active), source).unwrap();
        std::fs::write(root.join(replaced), source).unwrap();
        std::fs::write(
            root.join(shadowed),
            format!("{{% set request = {{}} %}}\n{source}"),
        )
        .unwrap();
        let review =
            super::super::super::run(root, &[active.into(), replaced.into(), shadowed.into()])
                .unwrap();
        let hits: Vec<_> = review
            .findings
            .iter()
            .filter_map(|hit| {
                let rule = hit.source.rule_id.as_deref()?;
                [SAFE.id, UNQUOTED.id].contains(&rule).then_some((
                    hit.location.path.as_str(),
                    hit.location.range.start_line,
                    rule,
                ))
            })
            .collect();
        assert_eq!(hits, [(active, 1, SAFE.id), (active, 2, UNQUOTED.id)]);
    }
}
