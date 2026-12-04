use std::{
    net::{IpAddr, Ipv6Addr},
    path::Path,
};

use anyhow::{Context, Result};
use tree_sitter::{Node, Parser};

use super::{flask, html, issue, read_snapshot_file, source_lines, Review, Rule, TOOL};
use crate::analyzers::artifact_policy::match_policy_paths;

pub(in crate::analyzers) const META_HTTP_EQUIV: Rule = Rule {
    id: "html-meta-http-equiv-typo",
    category: "correctness",
    subcategory: "markup.attributes",
    tool: TOOL,
    title: "HTML meta tag misspells http-equiv",
    reference: "https://html.spec.whatwg.org/multipage/semantics.html#attr-meta-http-equiv",
    enabled_by: "HTML documents",
};

pub(in crate::analyzers) const PLAINTEXT_LINK: Rule = Rule {
    id: "html-plaintext-http-link",
    category: "security",
    subcategory: "web.insecure-transport",
    tool: TOOL,
    title: "HTML link navigates to a plaintext HTTP URL",
    reference: "https://cwe.mitre.org/data/definitions/319.html",
    enabled_by: "HTML documents",
};

pub(in crate::analyzers) const ROBOTS_NOINDEX: Rule = Rule {
    id: "html-noindex-on-indexable-page",
    category: "correctness",
    subcategory: "markup.metadata",
    tool: TOOL,
    title: "Indexable HTML page requests no indexing",
    reference: "https://developers.google.com/search/docs/crawling-indexing/robots-meta-tag",
    enabled_by: "artifactChecks.htmlIndexablePaths",
};

struct DocumentChecks {
    correctness: bool,
    security: bool,
    indexable: bool,
}

pub fn is_html_document(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm"))
}

pub fn run_html(
    root: &Path,
    paths: &[String],
    correctness: bool,
    security: bool,
) -> Result<Review> {
    run_html_with_indexable_paths(root, paths, correctness, security, &[])
}

pub fn run_html_with_indexable_paths(
    root: &Path,
    paths: &[String],
    correctness: bool,
    security: bool,
    indexable_paths: &[String],
) -> Result<Review> {
    let mut targets = paths
        .iter()
        .filter(|path| is_html_document(path))
        .peekable();
    let mut review = Review::default();
    if targets.peek().is_none() {
        return Ok(review);
    }
    let indexable = correctness
        .then(|| match_policy_paths(indexable_paths, &ROBOTS_NOINDEX, &mut review.coverage));
    let root = root.canonicalize()?;
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_html::LANGUAGE.into())
        .context("could not load the HTML grammar")?;
    let mut flask_projects = flask::Projects::default();
    for path in targets {
        let Some(source) = read_snapshot_file(&root, Path::new(path)) else {
            review.coverage.push(issue(
                path,
                "read_failed",
                None,
                "Could not read HTML document",
            ));
            continue;
        };
        let path_in_root = Path::new(path);
        let has_template_syntax = flask::has_template_syntax(path_in_root, &source);
        let masked = has_template_syntax
            .then(|| flask::masked_document(&source))
            .flatten();
        if has_template_syntax
            && masked.is_none()
            && flask_projects.evidence(&root, path_in_root).is_some()
        {
            review.coverage.push(issue(
                path,
                "parse_failed",
                None,
                "Could not establish HTML structure for the Flask template",
            ));
            continue;
        }
        let markup = masked.as_deref().unwrap_or(source.as_bytes());
        let Some(tree) = parser.parse(markup, None) else {
            review.coverage.push(issue(
                path,
                "parse_failed",
                None,
                "Could not parse HTML document",
            ));
            continue;
        };
        if tree.root_node().has_error() {
            review.coverage.push(issue(
                path,
                "parse_failed",
                None,
                "Could not fully parse HTML document",
            ));
        }
        inspect(
            path,
            &source,
            markup,
            tree.root_node(),
            DocumentChecks {
                correctness,
                security,
                indexable: indexable.as_ref().is_some_and(|paths| paths.is_match(path)),
            },
            &mut review,
        );
    }
    Ok(review)
}

fn inspect(
    path: &str,
    source: &str,
    markup: &[u8],
    root: Node<'_>,
    checks: DocumentChecks,
    review: &mut Review,
) {
    let unchanged =
        |node: Node<'_>| markup[node.byte_range()] == source.as_bytes()[node.byte_range()];
    let mut cursor = root.walk();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if !matches!(node.kind(), "start_tag" | "self_closing_tag") {
            pending.extend(node.named_children(&mut cursor));
            continue;
        }
        if node.has_error() {
            continue;
        }
        let Some(tag) = html::child(node, "tag_name")
            .filter(|tag| unchanged(*tag))
            .and_then(|tag| tag.utf8_text(source.as_bytes()).ok())
        else {
            continue;
        };
        if checks.correctness && tag.eq_ignore_ascii_case("meta") {
            if let Some(name) = html::attribute_node(node, source, "https-equiv")
                .and_then(|attribute| html::child(attribute, "attribute_name"))
                .filter(|name| unchanged(*name))
            {
                review.findings.push(META_HTTP_EQUIV.finding(
                    path,
                    source_lines(source, &name.byte_range()),
                    "https-equiv",
                    "Use http-equiv so the browser recognizes the directive.".into(),
                ));
            }
        }
        if checks.indexable && tag.eq_ignore_ascii_case("meta") {
            if let Some(content) = robots_noindex(node, source).filter(|node| unchanged(*node)) {
                review.findings.push(ROBOTS_NOINDEX.finding(
                    path,
                    source_lines(source, &content.byte_range()),
                    "robots meta tag disallows indexing",
                    "Remove the noindex directive for this page if it is intended to appear in search results.".into(),
                ));
            }
        }
        if checks.security && tag.eq_ignore_ascii_case("a") {
            if let Some(attribute) =
                html::attribute_node(node, source, "href").filter(|attribute| {
                    unchanged(*attribute)
                        && html::attribute_value(*attribute, source).is_some_and(external_http)
                })
            {
                review.findings.push(PLAINTEXT_LINK.finding(
                    path,
                    source_lines(source, &attribute.byte_range()),
                    "href=\"http://…\"",
                    "Use an HTTPS destination if the linked service supports it.".into(),
                ));
            }
        }
    }
}

fn robots_noindex<'tree>(node: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let name = html::attribute(node, source, "name").flatten()?;
    if !name.trim().eq_ignore_ascii_case("robots") {
        return None;
    }
    let mut in_head = false;
    for parent in std::iter::successors(node.parent(), Node::parent) {
        let Some(name) = html::start_tag(parent)
            .and_then(|tag| html::child(tag, "tag_name"))
            .and_then(|tag| tag.utf8_text(source.as_bytes()).ok())
        else {
            continue;
        };
        if ["body", "template", "noscript", "svg", "math"]
            .iter()
            .any(|tag| name.eq_ignore_ascii_case(tag))
        {
            return None;
        }
        in_head |= name.eq_ignore_ascii_case("head");
    }
    let content = html::attribute_node(node, source, "content")?;
    let denies_index = html::attribute_value(content, source)?
        .split(',')
        .flat_map(|part| {
            part.split_ascii_whitespace()
                .take_while(|word| !word.contains(':'))
        })
        .any(|word| word.eq_ignore_ascii_case("noindex") || word.eq_ignore_ascii_case("none"));
    (in_head && denies_index).then_some(content)
}

fn external_http(value: &str) -> bool {
    let value = value.trim();
    if !value
        .get(..7)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
    {
        return false;
    }
    let authority = value[7..]
        .split(['/', '?', '#', '\\'])
        .next()
        .unwrap_or_default();
    let address = authority.rsplit('@').next().unwrap_or_default();
    let (host, port) = if let Some(ipv6) = address.strip_prefix('[') {
        let Some((host, suffix)) = ipv6.split_once(']') else {
            return false;
        };
        if host.parse::<Ipv6Addr>().is_err() || (!suffix.is_empty() && !suffix.starts_with(':')) {
            return false;
        }
        (host, suffix.strip_prefix(':'))
    } else {
        address
            .split_once(':')
            .map_or((address, None), |(host, port)| (host, Some(port)))
    };
    let host = host.trim_end_matches('.');
    if host.is_empty()
        || host
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
        || port.is_some_and(|port| !port.is_empty() && port.parse::<u16>().is_err())
    {
        return false;
    }
    let normalized = host.to_ascii_lowercase();
    normalized != "localhost"
        && !normalized.ends_with(".localhost")
        && !host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_template_syntax_without_losing_literal_html_checks() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::create_dir(root.join("templates")).unwrap();
        let mixed = "templates/mixed.html";
        let broken = "templates/broken.html";
        let unsupported = "templates/unsupported.html";
        std::fs::write(
            root.join("app.py"),
            r#"from flask import Flask, render_template
app = Flask(__name__)
@app.get("/")
def view():
    return render_template("unsupported.html")
"#,
        )
        .unwrap();
        std::fs::write(
            root.join(unsupported),
            r#"{% trans %}<a href="http://literal.example.invalid/docs">Text</a>{% endtrans %}"#,
        )
        .unwrap();
        std::fs::write(
            root.join(mixed),
            r#" <meta https-equiv="refresh">
<a href="http://literal.example.invalid/docs">Literal</a>
<a href="http://{{host}}/docs">Dynamic</a>
<meta https-{{ field }}="refresh">
<input value={{ request.args.get('display') }}>
"#,
        )
        .unwrap();
        std::fs::write(root.join(broken), "<p>{{ title }}</p>\n<a href=\"unclosed").unwrap();
        let review = run_html(
            root,
            &[mixed.into(), broken.into(), unsupported.into()],
            true,
            true,
        )
        .unwrap();
        let mut findings: Vec<_> = review
            .findings
            .iter()
            .map(|item| {
                (
                    item.location.range.start_line,
                    item.source.rule_id.as_deref(),
                )
            })
            .collect();
        findings.sort_unstable();
        assert_eq!(
            findings,
            [(1, Some(META_HTTP_EQUIV.id)), (2, Some(PLAINTEXT_LINK.id))]
        );
        assert_eq!(
            review
                .coverage
                .iter()
                .map(|issue| (issue.reason.as_str(), issue.path.as_deref()))
                .collect::<Vec<_>>(),
            [
                ("parse_failed", Some(broken)),
                ("parse_failed", Some(unsupported))
            ],
        );
    }

    #[test]
    fn incomplete_html_stays_unverified_while_well_formed_tags_are_checked() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("index.html"),
            "<META HTTPS-EQUIV=refresh>\n<a href='https://example.invalid' HREF='http://ignored.invalid'>Safe</a>\n<a href=\"http://incomplete.invalid",
        )
        .unwrap();
        let review = run_html(directory.path(), &["index.html".into()], true, true).unwrap();
        assert_eq!(review.findings.len(), 1);
        assert_eq!(
            review.findings[0].source.rule_id.as_deref(),
            Some(META_HTTP_EQUIV.id)
        );
        assert!(review.coverage.iter().any(|item| {
            item.reason == "parse_failed" && item.path.as_deref() == Some("index.html")
        }));
    }
}
