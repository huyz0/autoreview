mod attributes;
mod django;
mod document;
mod erb;
mod flask;
mod html;
mod jsf;
mod jsp;
mod jsp_policy;
mod lex;
mod visualforce;

use std::path::Path;

use anyhow::{anyhow, Context, Result};
use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue};
use tree_sitter::{Node, Parser};

use super::artifact_policy::{read_snapshot_file, source_lines, Rule};
pub(super) use attributes::RULES as ATTRIBUTE_RULES;
pub(super) use django::RULES as DJANGO_RULES;
pub use document::{is_html_document, run_html, run_html_with_config};
pub use jsp_policy::run as run_jsp_scripting_policy;
pub use visualforce::run as run_visualforce_csp_policy;
pub(super) use visualforce::{API_VERSION as VISUALFORCE_API_VERSION, CSP_HEADER as VISUALFORCE_CSP_HEADER};
pub(super) use document::{META_HTTP_EQUIV, MISSING_INTEGRITY, PLAINTEXT_LINK, ROBOTS_NOINDEX};
pub(super) use erb::{SCRIPT as ERB_SCRIPT_OUTPUT, UNESCAPED as ERB_UNESCAPED};
pub(super) use flask::{
    AUTOESCAPE_DISABLED as FLASK_AUTOESCAPE_DISABLED, UNESCAPED_SUFFIX as FLASK_UNESCAPED_SUFFIX,
};
pub(super) use flask::{
    REQUEST_SAFE as FLASK_REQUEST_SAFE, REQUEST_UNQUOTED as FLASK_REQUEST_UNQUOTED,
};

const TOOL: &str = "autoreview-templates";

pub(super) const EJS_UNESCAPED: Rule = Rule {
    id: "ejs-template-unescaped-output",
    category: "security",
    subcategory: "output.html",
    tool: TOOL,
    title: "EJS inserts dynamic output without HTML escaping",
    reference: "https://ejs.co/#tags",
    enabled_by: "EJS templates",
};

pub(super) const MUSTACHE_UNESCAPED: Rule = Rule {
    id: "mustache-template-unescaped-output",
    category: "security",
    subcategory: "output.html",
    tool: TOOL,
    title: "Mustache inserts dynamic output without HTML escaping",
    reference: "https://mustache.github.io/mustache.5.html#Variables",
    enabled_by: "Mustache templates",
};

pub(super) const EJS_SCRIPT_OUTPUT: Rule = Rule {
    id: "ejs-template-output-in-inline-script",
    title: "EJS inserts dynamic output into an inline script",
    ..EJS_UNESCAPED
};

pub(super) const MUSTACHE_SCRIPT_OUTPUT: Rule = Rule {
    id: "mustache-template-output-in-inline-script",
    title: "Mustache inserts dynamic output into an inline script",
    ..MUSTACHE_UNESCAPED
};

pub(super) const VUE_HTML: Rule = Rule {
    id: "vue-template-dynamic-v-html",
    title: "Vue renders a dynamic value with v-html",
    reference: "https://vuejs.org/guide/best-practices/security.html#html-injection",
    enabled_by: "Vue HTML templates",
    ..EJS_UNESCAPED
};

pub(super) const JVM_TEMPLATE_RULES: [&Rule; 4] = [
    &jsp::EL_UNESCAPED,
    &jsp::SPRING_EVAL,
    &jsf::OUTPUT_ESCAPE_DISABLED,
    &jsp_policy::SCRIPTING_INVALID,
];

#[derive(Clone, Copy)]
enum Format {
    Ejs,
    Mustache,
    Vue,
    Erb,
    Django,
    FlaskUnescaped,
    Jsf,
    Jsp,
}

impl Format {
    fn for_path(path: &Path) -> Option<Self> {
        match path.extension()?.to_str()? {
            "ejs" => Some(Self::Ejs),
            "mustache" | "mst" => Some(Self::Mustache),
            "vue" => Some(Self::Vue),
            "xhtml" => Some(Self::Jsf),
            "jsp" => Some(Self::Jsp),
            "django" | "djhtml" => Some(Self::Django),
            "j2" | "jinja" | "jinja2" if flask::is_unescaped_template_path(path) => {
                Some(Self::FlaskUnescaped)
            }
            "html" | "htm"
                if path
                    .components()
                    .any(|part| part.as_os_str() == "templates") =>
            {
                Some(Self::Django)
            }
            "erb"
                if matches!(
                    Path::new(path.file_stem()?)
                        .extension()
                        .and_then(|ext| ext.to_str()),
                    None | Some("html" | "htm" | "turbo_stream")
                ) =>
            {
                Some(Self::Erb)
            }
            _ => None,
        }
    }
}

#[derive(Default)]
pub struct Review {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

pub fn run(root: &Path, paths: &[String]) -> Result<Review> {
    let mut files: Vec<_> = paths
        .iter()
        .filter_map(|path| Format::for_path(Path::new(path)).map(|format| (path.clone(), format)))
        .collect();
    let mut review = Review::default();
    if files.is_empty() && !paths.iter().any(|path| flask::is_app_path(Path::new(path))) {
        return Ok(review);
    }
    let root = root.canonicalize()?;
    let mut html = Parser::new();
    html.set_language(&tree_sitter_html::LANGUAGE.into())
        .context("could not load the HTML grammar")?;
    let mut javascript = parser_for(Language::JavaScript)
        .ok_or_else(|| anyhow!("could not load the JavaScript grammar"))?;
    let mut ruby = None;
    let mut django_projects = std::collections::BTreeMap::new();
    let mut flask_projects = flask::Projects::default();
    let mut seen: std::collections::BTreeSet<_> =
        files.iter().map(|(path, _)| path.clone()).collect();
    for path in flask_projects.changed_templates(&root, paths) {
        if seen.insert(path.clone()) {
            if let Some(format) = Format::for_path(Path::new(&path)) {
                files.push((path, format));
            }
        }
    }
    for (path, format) in files {
        let path = path.as_str();
        let django = matches!(format, Format::Django)
            && django::is_template(&root, Path::new(path), &mut django_projects);
        let flask = (matches!(format, Format::Django | Format::FlaskUnescaped) && !django)
            .then(|| flask_projects.evidence(&root, Path::new(path)))
            .flatten();
        if matches!(format, Format::Django | Format::FlaskUnescaped) && !django && flask.is_none() {
            continue;
        }
        let Some(source) = read_snapshot_file(&root, Path::new(path)) else {
            if root.join(path).symlink_metadata().is_ok() {
                review
                    .coverage
                    .push(issue(path, "read_failed", None, "Could not read template"));
            }
            continue;
        };
        match format {
            Format::Vue => inspect_vue(path, &source, &mut html, &mut javascript, &mut review),
            Format::Django if django => review
                .findings
                .extend(django::inspect(path, &source, &mut html)),
            Format::Django | Format::FlaskUnescaped => {
                if let Some(evidence) = flask {
                    review
                        .findings
                        .extend(flask::inspect(path, &source, evidence, &mut html));
                }
            }
            Format::Jsf => review.findings.extend(jsf::inspect(path, &source)),
            Format::Jsp => review
                .findings
                .extend(jsp::inspect(path, &source, &mut html)),
            Format::Erb => erb::inspect(
                path,
                &source,
                &mut html,
                &mut javascript,
                &mut ruby,
                &mut review,
            ),
            Format::Ejs | Format::Mustache => {
                inspect_server(
                    path,
                    &source,
                    format,
                    &mut html,
                    &mut javascript,
                    &mut review,
                );
            }
        }
    }
    Ok(review)
}

fn inspect_server(
    path: &str,
    source: &str,
    format: Format,
    html_parser: &mut Parser,
    javascript: &mut Parser,
    review: &mut Review,
) {
    let (tags, unescaped, inline_script) = match format {
        Format::Ejs => (lex::ejs(source), &EJS_UNESCAPED, &EJS_SCRIPT_OUTPUT),
        Format::Mustache => (
            lex::mustache(source),
            &MUSTACHE_UNESCAPED,
            &MUSTACHE_SCRIPT_OUTPUT,
        ),
        Format::Vue
        | Format::Erb
        | Format::Django
        | Format::FlaskUnescaped
        | Format::Jsf
        | Format::Jsp => return,
    };
    if let Some(offset) = tags.error {
        review.coverage.push(issue(
            path,
            "parse_failed",
            Some(line_at(source, offset)),
            "Incomplete or invalid template tag",
        ));
    }
    if tags.output.is_empty() {
        return;
    }
    review.findings.extend(attributes::inspect(
        path,
        source,
        format,
        &tags,
        html_parser,
        |expression| {
            !matches!(format, Format::Ejs)
                || matches!(classify(javascript, expression), Some(Expression::Dynamic))
        },
    ));
    let scripts = script_ranges(path, source, &tags.mask, html_parser, review);
    let mut script = 0;
    for output in tags.output {
        while scripts
            .get(script)
            .is_some_and(|span| span.end <= output.span.start)
        {
            script += 1;
        }
        let in_script = scripts
            .get(script)
            .is_some_and(|span| span.start <= output.span.start && output.span.end <= span.end);
        if !in_script && !output.raw {
            continue;
        }
        let kind = if matches!(format, Format::Ejs) {
            let Some(kind) = classify(javascript, output.expression) else {
                review.coverage.push(issue(
                    path,
                    "expression_parse_failed",
                    Some(line_at(source, output.span.start)),
                    "Could not parse EJS output expression",
                ));
                continue;
            };
            kind
        } else {
            Expression::Dynamic
        };
        let (rule, snippet, message) = match (kind, in_script, output.raw) {
            (Expression::Literal, _, _) => continue,
            (_, true, _) => (
                inline_script,
                "template output inside script",
                "This value is inserted into executable script content. Keep it out of inline code or serialize it as data with escaping for the HTML script boundary.",
            ),
            (Expression::Dynamic, false, true) => (
                unescaped,
                "unescaped template output",
                "This template tag disables HTML escaping. Use escaped output for text or pass sanitized HTML when markup is intentional.",
            ),
            _ => continue,
        };
        review.findings.push(rule.finding(
            path,
            source_lines(source, &output.span),
            snippet,
            message.into(),
        ));
    }
}

fn script_ranges(
    path: &str,
    source: &str,
    masks: &[std::ops::Range<usize>],
    html_parser: &mut Parser,
    review: &mut Review,
) -> Vec<std::ops::Range<usize>> {
    if !source
        .as_bytes()
        .windows(7)
        .any(|part| part.eq_ignore_ascii_case(b"<script"))
    {
        return Vec::new();
    }
    let masked = mask_spans(source, masks);
    let Some(tree) = html_parser.parse(&masked, None) else {
        return Vec::new();
    };
    let root = tree.root_node();
    if root.has_error() {
        review.coverage.push(issue(
            path,
            "partial_html_parse",
            None,
            "Could not establish all HTML script boundaries in template",
        ));
    }
    html::scripts(root, source)
}

fn mask_spans(source: &str, masks: &[std::ops::Range<usize>]) -> Vec<u8> {
    let mut masked = source.as_bytes().to_vec();
    for span in masks {
        for byte in &mut masked[span.clone()] {
            if !matches!(*byte, b'\n' | b'\r') {
                *byte = b' ';
            }
        }
    }
    masked
}

fn inspect_vue(
    path: &str,
    source: &str,
    html_parser: &mut Parser,
    javascript: &mut Parser,
    review: &mut Review,
) {
    let Some(tree) = html_parser.parse(source, None) else {
        review.coverage.push(issue(
            path,
            "parse_failed",
            None,
            "Could not parse Vue template",
        ));
        return;
    };
    let root = tree.root_node();
    let mut roots = html::vue_roots(root, source);
    if roots.is_empty() {
        roots.push(root);
    }
    for template in roots {
        if let Some(tag) = html::start_tag(template) {
            let line = Some(line_at(source, tag.start_byte()));
            if html::attribute(tag, source, "src").is_some() {
                review.coverage.push(issue(
                    path,
                    "external_template",
                    line,
                    "An externally referenced Vue template was not analyzed",
                ));
                continue;
            }
            if html::attribute(tag, source, "lang")
                .flatten()
                .is_some_and(|lang| !lang.eq_ignore_ascii_case("html"))
            {
                review.coverage.push(issue(
                    path,
                    "unsupported_template_language",
                    line,
                    "The Vue template language is not supported",
                ));
                continue;
            }
        }
        if template.has_error() {
            review.coverage.push(issue(
                path,
                "partial_html_parse",
                Some(line_at(source, template.start_byte())),
                "Could not establish all Vue template boundaries",
            ));
        }
        for (name, value) in html::vue_directives(template, source) {
            match classify(javascript, value) {
                Some(Expression::Literal) => {}
                Some(_) => review.findings.push(VUE_HTML.finding(
                    path,
                    source_lines(source, &name.byte_range()),
                    "v-html",
                    "This directive renders a dynamic value as HTML. Use text interpolation for text, or sanitize the HTML before passing it to v-html.".into(),
                )),
                None => review.coverage.push(issue(path, "expression_parse_failed", Some(line_at(source, name.start_byte())), "Could not parse the Vue v-html expression")),
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Expression {
    Literal,
    StaticInclude,
    Dynamic,
}

fn classify(parser: &mut Parser, expression: &str) -> Option<Expression> {
    let expression = format!("({});", expression.trim().trim_end_matches(';'));
    let tree = parser.parse(&expression, None)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let mut value = html::child(root, "expression_statement")?.named_child(0)?;
    while value.kind() == "parenthesized_expression" {
        let mut cursor = value.walk();
        let next = value
            .named_children(&mut cursor)
            .find(|node| node.kind() != "comment");
        value = next?;
    }
    if literal_output(value, 32) {
        return Some(Expression::Literal);
    }
    if literal_include(value, &expression) {
        return Some(Expression::StaticInclude);
    }
    Some(Expression::Dynamic)
}

fn literal_output(value: Node<'_>, depth: usize) -> bool {
    if depth == 0 {
        return false;
    }
    match value.kind() {
        "string" | "number" | "true" | "false" | "null" => true,
        "template_string" => html::child(value, "template_substitution").is_none(),
        "ternary_expression" => ["consequence", "alternative"].into_iter().all(|field| {
            value
                .child_by_field_name(field)
                .is_some_and(|part| literal_output(part, depth - 1))
        }),
        "parenthesized_expression" => {
            let mut cursor = value.walk();
            let part = value
                .named_children(&mut cursor)
                .find(|node| node.kind() != "comment");
            part.is_some_and(|part| literal_output(part, depth - 1))
        }
        _ => false,
    }
}

fn literal_include(value: Node<'_>, source: &str) -> bool {
    if value.kind() != "call_expression" {
        return false;
    }
    let Some(call) = value.child_by_field_name("function") else {
        return false;
    };
    if call.kind() != "identifier" || call.utf8_text(source.as_bytes()).ok() != Some("include") {
        return false;
    }
    value
        .child_by_field_name("arguments")
        .and_then(|args| args.named_child(0))
        .is_some_and(|arg| {
            arg.kind() == "string"
                && html::child(arg, "string_fragment").is_some()
                && html::child(arg, "escape_sequence").is_none()
        })
}

fn line_at(source: &str, offset: usize) -> u32 {
    source_lines(source, &(offset..offset)).start_line
}

fn issue(path: &str, reason: &str, line: Option<u32>, description: &str) -> AnalysisCoverageIssue {
    AnalysisCoverageIssue {
        analyzer: TOOL.into(),
        reason: reason.into(),
        scope: "file".into(),
        path: Some(path.into()),
        line,
        rule: None,
        detail: format!("{description} in {path}."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(path: &str, source: &str) -> Review {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join(path), source).unwrap();
        run(directory.path(), &[path.into()]).unwrap()
    }

    fn hits(review: &Review) -> Vec<(u32, &str)> {
        review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.location.range.start_line,
                    finding.source.rule_id.as_deref().unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn checks_literal_attribute_context_and_inert_mustache_blocks() {
        let review = scan(
            "links.mustache",
            r#"<input value=prefix-{{display_name}}>
<a href='{{link}}'>Profile</a>
<a href='/people/{{name}}'>Static prefix</a>
<a href="{{link}}" HREF="/another/">Duplicate</a>
<input {{dynamic_name}}={{display_name}}>
<textarea><a href="{{link}}">Text</a></textarea>
<title><a href="{{link}}">Text</a></title>
<script type="application/json"><a href="{{link}}">Data</a></script>
<script type="x-tmpl-mustache">
<a href="{{link}}">Template</a>
</script>
<script type="x-tmpl-mustache" src="/static.js"><a href="{{link}}">External</a></script>
<noscript><a href="{{link}}">Depends on scripting</a></noscript>
"#,
        );
        assert_eq!(
            hits(&review),
            [
                (1, "html-template-unquoted-dynamic-attribute"),
                (2, "html-template-direct-dynamic-href"),
                (10, "html-template-direct-dynamic-href"),
            ]
        );
    }

    #[test]
    fn handles_multiline_ejs_output_and_keeps_literal_links_quiet() {
        let review = scan(
            "links.ejs",
            "<input value=<%=\n  displayName\n%>>\n<a href=\"<%= '/people/' %>\">List</a>\n<a href=\"<%= target.url %>\">Profile</a>\n<a <%- 'href=\"/people/\"' %> href=\"<%= target.url %>\">Generated header</a>",
        );
        assert_eq!(
            hits(&review),
            [
                (1, "html-template-unquoted-dynamic-attribute"),
                (5, "html-template-direct-dynamic-href"),
            ]
        );
    }

    #[test]
    fn ejs_distinguishes_outputs_and_executable_script_bodies() {
        let review = scan(
            "page.ejs",
            r#"<%- include('header') %>
<%- include(selected) %>
<%= safeText %>
<%- dynamic -%>
<%- '<em>fixed</em>' %>
<%%- literal %>
<%# This is a comment %>
<script><%= payload %></script>
<script type="module">const data = <%- other %>;</script>
<script type="application/json"><%= json %></script>
<script src="loader.js"><%= unused %></script>
<style>p { color: <%= color %>; }</style>
<%- expanded ? 'aria-expanded="true"' : '' %>
"#,
        );
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        assert_eq!(
            hits(&review),
            [
                (2, EJS_UNESCAPED.id),
                (4, EJS_UNESCAPED.id),
                (8, EJS_SCRIPT_OUTPUT.id),
                (9, EJS_SCRIPT_OUTPUT.id),
            ]
        );
    }

    #[test]
    fn mustache_respects_delimiter_changes_and_output_kind() {
        let review = scan(
            "page.mustache",
            r#"{{value}}
{{! ignored }}
{{> header }}
{{{html}}}
{{& direct}}
{{=<% %>=}}
<%old%>
<%& current%>
<script><%payload%></script>
<script type="x-tmpl-mustache"><%content%></script>
<%={{ }}=%>
{{{again}}}
"#,
        );
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        assert_eq!(
            hits(&review),
            [
                (4, MUSTACHE_UNESCAPED.id),
                (5, MUSTACHE_UNESCAPED.id),
                (8, MUSTACHE_UNESCAPED.id),
                (9, MUSTACHE_SCRIPT_OUTPUT.id),
                (12, MUSTACHE_UNESCAPED.id),
            ]
        );
    }

    #[test]
    fn erb_checks_escaping_and_javascript_contexts() {
        let review = scan(
            "page.html.erb",
            r#"<p><%= @title %></p>
<p><%= raw @title %></p>
<p><%== @other_title %></p>
<p><%= @body.html_safe %></p>
<p><%= raw("<b>fixed</b>") %></p>
<p><%= raw(sanitize(@body)) %></p>
<%= content_tag :span, @body, {}, false %>
<%= content_tag :span, @body, {}, true %>
<% if ready %><%= form_tag "/search" do %>Search<% end %><% end %>
<%%= raw @literal %>
<script>const title = <%= @title %>;</script>
<script>const title = '<%= j @title %>';</script>
<script>const title = <%= j @title %>;</script>
<script>const data = <%= raw(json_escape(@data.to_json)) %>;</script>
<script>const data = '<%= raw(json_escape(@data.to_json)) %>';</script>
<script type="application/json"><%= @data.to_json %></script>
<script src="example.js"><%= ignored %></script>
"#,
        );
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);
        assert_eq!(
            hits(&review),
            [
                (2, ERB_UNESCAPED.id),
                (3, ERB_UNESCAPED.id),
                (4, ERB_UNESCAPED.id),
                (7, ERB_UNESCAPED.id),
                (11, ERB_SCRIPT_OUTPUT.id),
                (13, ERB_SCRIPT_OUTPUT.id),
                (15, ERB_SCRIPT_OUTPUT.id),
            ]
        );
        let configured = scan("configuration.yaml.erb", "value: <%== @data %>");
        assert!(configured.findings.is_empty());
        assert!(configured.coverage.is_empty());
        let broken = scan("page.erb", "<div>\n<%== @item");
        assert_eq!(broken.coverage[0].reason, "parse_failed");
        assert_eq!(broken.coverage[0].line, Some(2));
    }

    #[test]
    fn vue_identifies_directives_and_preserves_parse_coverage() {
        let review = scan(
            "page.vue",
            r#"<template>
  <!-- <div v-html="ignored"></div> -->
  <div v-pre><span v-html="ignored"></span></div>
  <span :title="'v-html=&quot;ignored&quot;'"></span>
  <span v-html="'<b>literal</b>'"></span>
  <span v-html="message"></span>
  {{ '<i v-html="ignored"></i>' }}
  <span>{{ plainText }}</span>
</template>
<script setup>
const text = '<span v-html="ignored"></span>';
</script>
"#,
        );
        assert_eq!(hits(&review), [(6, VUE_HTML.id)]);
        assert!(review.coverage.is_empty(), "{:?}", review.coverage);

        let unsupported = scan("page.vue", "<template lang=\"pug\">p hello</template>");
        assert_eq!(
            unsupported.coverage[0].reason,
            "unsupported_template_language"
        );
        let external = scan("page.vue", "<template src=\"./page.html\" />");
        assert_eq!(external.coverage[0].reason, "external_template");
        let broken = scan("page.ejs", "<div>\n<%- missing\n");
        assert_eq!(broken.coverage[0].reason, "parse_failed");
        assert_eq!(broken.coverage[0].line, Some(2));
    }
}
