use std::{
    collections::{BTreeMap, BTreeSet},
    io::ErrorKind,
    ops::Range,
    path::{Component, Path, PathBuf},
};

use anyhow::Result;
use autoreview_schema::{AnalysisCoverageIssue, Location, LocationRange, Severity, Side};
use roxmltree::{Document, Node};

use super::{jsp, source_lines, Review, Rule, TOOL};
use crate::analyzers::artifact_policy::read_xml_snapshot;

const JSP_NAMESPACE: &str = "http://java.sun.com/JSP/Page";
const WEB_APP_NAMESPACES: &[&str] = &[
    "https://jakarta.ee/xml/ns/jakartaee",
    "http://xmlns.jcp.org/xml/ns/javaee",
    "http://java.sun.com/xml/ns/javaee",
];

pub(super) const SCRIPTING_INVALID: Rule = Rule {
    id: "jsp-scripting-prohibited-by-web-xml",
    category: "correctness",
    subcategory: "correctness.configuration",
    tool: TOOL,
    title: "JSP scripting element violates its web.xml policy",
    reference: "https://jakarta.ee/specifications/pages/3.1/jakarta-server-pages-spec-3.1",
    enabled_by: "JSP property group with scripting-invalid enabled",
};

struct Group {
    patterns: Vec<Pattern>,
    invalid: Option<LocationRange>,
    xml: Option<bool>,
}

enum Pattern {
    Exact(String),
    Extension(String),
    Prefix(String),
}

impl Pattern {
    fn parse(value: &str) -> Option<Self> {
        if let Some(ext) = value.strip_prefix("*.") {
            return (!ext.is_empty() && ext.bytes().all(|byte| byte.is_ascii_alphanumeric()))
                .then(|| Self::Extension(ext.to_owned()));
        }
        let path = value.strip_prefix('/')?;
        if let Some(prefix) = path
            .strip_suffix("/*")
            .or_else(|| (path == "*").then_some(""))
        {
            return (prefix.is_empty() || direct_url_path(prefix))
                .then(|| Self::Prefix(prefix.to_owned()));
        }
        direct_url_path(path).then(|| Self::Exact(path.to_owned()))
    }

    fn matches(&self, path: &str) -> bool {
        match self {
            Self::Exact(value) => value == path,
            Self::Extension(ext) => Path::new(path)
                .extension()
                .is_some_and(|value| value == ext.as_str()),
            Self::Prefix(prefix) => {
                prefix.is_empty()
                    || path == prefix
                    || path
                        .strip_prefix(prefix)
                        .is_some_and(|suffix| suffix.starts_with('/'))
            }
        }
    }
}

pub fn run(root: &Path, changed: &[String]) -> Result<Review> {
    let mut review = Review::default();
    if !changed
        .iter()
        .any(|path| is_jsp(Path::new(path)) || is_descriptor(Path::new(path)))
    {
        return Ok(review);
    }
    let root = root.canonicalize()?;
    let mut candidates = BTreeSet::new();
    let mut descriptors = BTreeMap::new();
    for path in changed
        .iter()
        .map(Path::new)
        .filter(|path| is_normal_path(path))
    {
        if is_jsp(path) {
            candidates.insert(path.to_path_buf());
        } else if is_descriptor(path) {
            let Some(web_root) = path.parent().and_then(Path::parent) else {
                continue;
            };
            let groups = read_descriptor(&root, path);
            if let Some(groups) = &groups {
                candidates.extend(
                    groups
                        .iter()
                        .filter(|group| group.invalid.is_some())
                        .flat_map(|group| &group.patterns)
                        .filter_map(|pattern| match pattern {
                            Pattern::Exact(value) if is_jsp(Path::new(value)) => {
                                Some(web_root.join(value))
                            }
                            _ => None,
                        }),
                );
            }
            descriptors.insert(path.to_path_buf(), groups);
        }
    }
    for path in candidates {
        let Some((web_root, descriptor)) = web_owner(&root, &path) else {
            continue;
        };
        let Ok(relative) = path.strip_prefix(web_root) else {
            continue;
        };
        let Some(relative) = relative.to_str().map(|value| value.replace('\\', "/")) else {
            continue;
        };
        let Some(groups) = descriptors
            .entry(descriptor.clone())
            .or_insert_with(|| read_descriptor(&root, &descriptor))
        else {
            continue;
        };
        let mut matching = groups
            .iter()
            .filter(|group| group.patterns.iter().any(|item| item.matches(&relative)));
        let Some(group) = matching.next() else {
            continue;
        };
        let Some(range) = group.invalid else {
            continue;
        };
        if matching.next().is_some()
            || !group
                .patterns
                .iter()
                .any(|item| matches!(item, Pattern::Exact(value) if value == &relative))
        {
            continue;
        }
        let Some(source) = read_xml_snapshot(&root, &path) else {
            continue;
        };
        let display = path.to_string_lossy().replace('\\', "/");
        let xml = group
            .xml
            .unwrap_or_else(|| path.extension().is_some_and(|ext| ext == "jspx"));
        let spans = if xml {
            jspx_spans(&source)
        } else if group.xml.is_none() && source.contains(JSP_NAMESPACE) {
            continue;
        } else {
            jsp::scripting_spans(&source)
        };
        let Some(spans) = spans else {
            review.coverage.push(AnalysisCoverageIssue {
                analyzer: TOOL.into(),
                reason: "parse_failed".into(),
                scope: "file".into(),
                path: Some(display),
                line: None,
                rule: Some(SCRIPTING_INVALID.id.into()),
                detail: "Could not prove complete scripting elements in the JSP translation unit."
                    .into(),
            });
            continue;
        };
        let policy = Location {
            path: descriptor.to_string_lossy().replace('\\', "/"),
            range,
            snippet: "Matched JSP property group forbids scripting".into(),
            side: Side::New,
        };
        for span in spans {
            let mut finding = SCRIPTING_INVALID.finding(
                &display,
                source_lines(&source, &span),
                "JSP scripting element",
                "Move the Java code into a servlet or supported tag and render its result without a JSP scripting element.".into(),
            );
            finding.severity = Severity::Info;
            finding.related_locations = Some(vec![policy.clone()]);
            review.findings.push(finding);
        }
    }
    Ok(review)
}

fn direct_url_path(path: &str) -> bool {
    !path.is_empty()
        && path.split('/').all(|component| {
            !component.is_empty()
                && !matches!(component, "." | "..")
                && component
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        })
}

fn is_normal_path(path: &Path) -> bool {
    path.components()
        .all(|component| matches!(component, Component::Normal(_)))
}

fn is_jsp(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| matches!(ext.to_str(), Some("jsp" | "jspx")))
}

fn is_descriptor(path: &Path) -> bool {
    path.ends_with("WEB-INF/web.xml")
}

fn web_owner<'path>(root: &Path, path: &'path Path) -> Option<(&'path Path, PathBuf)> {
    for directory in path.parent()?.ancestors() {
        let descriptor = directory.join("WEB-INF/web.xml");
        match root.join(&descriptor).symlink_metadata() {
            Ok(_) => return Some((directory, descriptor)),
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(_) => return None,
        }
    }
    None
}

fn read_descriptor(root: &Path, path: &Path) -> Option<Vec<Group>> {
    let source = read_xml_snapshot(root, path)?;
    let document = Document::parse(&source).ok()?;
    let root = document.root_element();
    let namespace = root.tag_name().namespace()?;
    if root.tag_name().name() != "web-app" || !WEB_APP_NAMESPACES.contains(&namespace) {
        return None;
    }
    let mut configurations = child_nodes(root, namespace, "jsp-config");
    let configuration = configurations.next()?;
    if configurations.next().is_some() {
        return None;
    }
    child_nodes(configuration, namespace, "jsp-property-group")
        .map(|group| {
            let patterns = child_nodes(group, namespace, "url-pattern")
                .map(|node| Pattern::parse(leaf_text(node)?))
                .collect::<Option<_>>()?;
            let mut invalid = child_nodes(group, namespace, "scripting-invalid");
            let invalid_node = invalid.next();
            if invalid.next().is_some() {
                return None;
            }
            let invalid = match invalid_node {
                Some(node) => flag(node)?.then(|| source_lines(&source, &node.range())),
                None => None,
            };
            let mut xml = child_nodes(group, namespace, "is-xml");
            let xml_flag = xml.next();
            if xml.next().is_some() {
                return None;
            }
            let xml = match xml_flag {
                Some(node) => Some(flag(node)?),
                None => None,
            };
            Some(Group {
                patterns,
                invalid,
                xml,
            })
        })
        .collect()
}

fn child_nodes<'tree, 'source: 'tree>(
    parent: Node<'tree, 'source>,
    namespace: &'tree str,
    name: &'static str,
) -> impl Iterator<Item = Node<'tree, 'source>> + 'tree {
    parent.children().filter(move |node| {
        node.is_element()
            && node.tag_name().namespace() == Some(namespace)
            && node.tag_name().name() == name
    })
}

fn leaf_text<'tree>(node: Node<'tree, '_>) -> Option<&'tree str> {
    let mut content = node.children().filter(|node| !node.is_comment());
    let text = content.next().filter(Node::is_text)?.text()?.trim();
    content.next().is_none().then_some(text)
}

fn flag(node: Node<'_, '_>) -> Option<bool> {
    match leaf_text(node)? {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn jspx_spans(source: &str) -> Option<Vec<Range<usize>>> {
    let document = Document::parse(source).ok()?;
    Some(
        document
            .descendants()
            .filter(|node| {
                node.is_element()
                    && node.tag_name().namespace() == Some(JSP_NAMESPACE)
                    && matches!(
                        node.tag_name().name(),
                        "declaration" | "scriptlet" | "expression"
                    )
            })
            .map(|node| node.range())
            .collect(),
    )
}
