use std::{
    net::{IpAddr, Ipv6Addr},
    path::Path,
};

use anyhow::{Context, Result};
use tree_sitter::{Node, Parser};

use super::{html, issue, read_snapshot_file, source_lines, Review, Rule, TOOL};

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
    let mut targets = paths
        .iter()
        .filter(|path| is_html_document(path))
        .peekable();
    let mut review = Review::default();
    if targets.peek().is_none() {
        return Ok(review);
    }
    let root = root.canonicalize()?;
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_html::LANGUAGE.into())
        .context("could not load the HTML grammar")?;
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
        let Some(tree) = parser.parse(&source, None) else {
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
            tree.root_node(),
            correctness,
            security,
            &mut review,
        );
    }
    Ok(review)
}

fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    correctness: bool,
    security: bool,
    review: &mut Review,
) {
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
        let Some(tag) =
            html::child(node, "tag_name").and_then(|tag| tag.utf8_text(source.as_bytes()).ok())
        else {
            continue;
        };
        if correctness && tag.eq_ignore_ascii_case("meta") {
            if let Some(name) = html::attribute_node(node, source, "https-equiv")
                .and_then(|attribute| html::child(attribute, "attribute_name"))
            {
                review.findings.push(META_HTTP_EQUIV.finding(
                    path,
                    source_lines(source, &name.byte_range()),
                    "https-equiv",
                    "Use http-equiv so the browser recognizes the directive.".into(),
                ));
            }
        }
        if security && tag.eq_ignore_ascii_case("a") {
            if let Some(attribute) =
                html::attribute_node(node, source, "href").filter(|attribute| {
                    html::attribute_value(*attribute, source).is_some_and(external_http)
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
