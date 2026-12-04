use std::{collections::BTreeSet, ops::Range, path::Path};

use anyhow::{Context, Result};
use roxmltree::Document;
use tree_sitter::{Node, Parser};

use super::{html, issue, read_snapshot_file, source_lines, Review, Rule, TOOL};
use crate::analyzers::artifact_policy::{match_policy_paths, read_xml_snapshot};

const SETTING: &str = "artifactChecks.visualforceCspPaths";
const METADATA_NAMESPACE: &str = "http://soap.sforce.com/2006/04/metadata";
const MINIMUM_CSP_VERSION: u16 = 55;

pub(in crate::analyzers) const API_VERSION: Rule = Rule {
    id: "visualforce-csp-api-version-required",
    category: "security",
    subcategory: "web.content-security-policy",
    tool: TOOL,
    title: "Visualforce API version is below the CSP header requirement",
    reference:
        "https://developer.salesforce.com/docs/atlas.en-us.api_meta.meta/api_meta/meta_pages.htm",
    enabled_by: SETTING,
};

pub(in crate::analyzers) const CSP_HEADER: Rule = Rule {
    id: "visualforce-csp-header-required",
    category: "security",
    subcategory: "web.content-security-policy",
    tool: TOOL,
    title: "Visualforce page does not enable the required CSP header",
    reference:
        "https://developer.salesforce.com/docs/atlas.en-us.pages.meta/pages/pages_compref_page.htm",
    enabled_by: SETTING,
};

pub fn run(root: &Path, changed: &[String], patterns: &[String]) -> Result<Review> {
    let mut review = Review::default();
    let scopes = match_policy_paths(patterns, &CSP_HEADER, &mut review.coverage);
    let pages: BTreeSet<_> = changed
        .iter()
        .filter_map(|name| {
            let name = name.strip_suffix("-meta.xml").unwrap_or(name);
            (name.ends_with(".page") && scopes.is_match(name)).then_some(name)
        })
        .collect();
    if pages.is_empty() {
        return Ok(review);
    }
    let root = root.canonicalize()?;
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_html::LANGUAGE.into())
        .context("could not load the Visualforce markup grammar")?;
    for page in pages {
        let metadata_path = format!("{page}-meta.xml");
        let Some(metadata) = read_xml_snapshot(&root, Path::new(&metadata_path)) else {
            review.coverage.push(issue(
                &metadata_path,
                "read_failed",
                None,
                "Could not read Visualforce page metadata",
            ));
            continue;
        };
        let Some((version, range)) = api_version(&metadata) else {
            review.coverage.push(issue(
                &metadata_path,
                "parse_failed",
                None,
                "Could not establish the Visualforce page API version",
            ));
            continue;
        };
        if version < MINIMUM_CSP_VERSION {
            review.findings.push(API_VERSION.finding(
                &metadata_path,
                source_lines(&metadata, &range),
                "Visualforce API version",
                format!("Use API version {MINIMUM_CSP_VERSION} or newer to enable the Visualforce CSP header."),
            ));
            continue;
        }
        let Some(source) = read_snapshot_file(&root, Path::new(page)) else {
            review.coverage.push(issue(
                page,
                "read_failed",
                None,
                "Could not read the Visualforce page",
            ));
            continue;
        };
        let Some(tree) = parser.parse(&source, None) else {
            review.coverage.push(issue(
                page,
                "parse_failed",
                None,
                "Could not parse the Visualforce page",
            ));
            continue;
        };
        let Some((page_node, tag)) = single_page(tree.root_node(), &source) else {
            review.coverage.push(issue(
                page,
                "parse_failed",
                None,
                "Could not establish a single Visualforce page root",
            ));
            continue;
        };
        if html::children(page_node)
            .filter(|node| node.kind() == "comment")
            .any(|node| {
                node.utf8_text(source.as_bytes())
                    .ok()
                    .and_then(|comment| comment.strip_prefix("<!--")?.strip_suffix("-->"))
                    .is_some_and(|comment| comment.trim().eq_ignore_ascii_case("deprecated"))
            })
        {
            continue;
        }
        let attribute = html::attribute(tag, &source, "cspHeader");
        if attribute.flatten().is_none_or(|value| {
            let value = value.trim();
            value.is_empty() || value.eq_ignore_ascii_case("false")
        }) {
            let target = html::attribute_node(tag, &source, "cspHeader")
                .or_else(|| html::child(tag, "tag_name"))
                .unwrap_or(tag);
            review.findings.push(CSP_HEADER.finding(
                page,
                source_lines(&source, &target.byte_range()),
                "Visualforce page CSP header control",
                "Set cspHeader to true for this Visualforce page.".into(),
            ));
        }
    }
    Ok(review)
}

fn api_version(source: &str) -> Option<(u16, Range<usize>)> {
    let document = Document::parse(source).ok()?;
    let root = document.root_element();
    if root.tag_name().name() != "ApexPage"
        || root.tag_name().namespace() != Some(METADATA_NAMESPACE)
    {
        return None;
    }
    let mut versions = root.children().filter(|node| {
        node.is_element()
            && node.tag_name().name() == "apiVersion"
            && node.tag_name().namespace() == Some(METADATA_NAMESPACE)
    });
    let version = versions.next()?;
    if versions.next().is_some() || version.children().any(|node| !node.is_text()) {
        return None;
    }
    let (major, decimal) = version.text()?.trim().split_once('.')?;
    if major.is_empty()
        || !major.bytes().all(|byte| byte.is_ascii_digit())
        || decimal.is_empty()
        || !decimal.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some((major.parse().ok()?, version.range()))
}

fn single_page<'tree>(root: Node<'tree>, source: &str) -> Option<(Node<'tree>, Node<'tree>)> {
    if root.has_error() {
        return None;
    }
    let mut elements = html::children(root).filter(|node| node.kind() == "element");
    let page = elements.next()?;
    if elements.next().is_some() {
        return None;
    }
    let tag = html::start_tag(page)?;
    let name = html::child(tag, "tag_name")?
        .utf8_text(source.as_bytes())
        .ok()?;
    name.eq_ignore_ascii_case("apex:page")
        .then_some((page, tag))
}
