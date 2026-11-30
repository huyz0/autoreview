use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use anyhow::Context;
use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::{AgentFinding, Location, LocationRange, Side};
use globset::{Glob, GlobSetBuilder};
use roxmltree::{Document, ParsingOptions};
use tree_sitter::Node;

use super::artifact_policy::{read_snapshot_file, source_lines, Rule};

pub(super) const RULE: Rule = Rule {
    id: "mybatis-record-constructor-argument-unnamed",
    category: "correctness",
    subcategory: "backend.persistence-mapping",
    tool: "autoreview-mybatis",
    title: "MyBatis record constructor argument has no name",
    reference: "https://mybatis.org/mybatis-3/sqlmap-xml.html#constructor",
    enabled_by: "artifactChecks.mybatisNamedRecordArguments",
};

pub fn run_mybatis_mapper_policy(
    root: &Path,
    changed: &[String],
    patterns: &[String],
) -> anyhow::Result<Vec<AgentFinding>> {
    if patterns.is_empty() {
        return Ok(Vec::new());
    }
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        builder.add(Glob::new(pattern)?);
    }
    let paths = builder.build()?;
    let root = root.canonicalize()?;
    let changed: BTreeSet<_> = changed.iter().map(String::as_str).collect();
    let scope = if changed.iter().any(|path| path.ends_with(".java")) {
        tracked_paths(&root)?
    } else {
        changed.iter().map(|path| (*path).to_owned()).collect()
    };
    let mut findings = Vec::new();
    for path in scope
        .iter()
        .filter(|path| path.ends_with(".xml") && paths.is_match(path))
    {
        let Some(source) = read_snapshot_file(&root, Path::new(path)) else {
            continue;
        };
        // MyBatis XML normally includes a DOCTYPE. roxmltree does not
        // resolve the external DTD or fetch it over the network.
        let document = Document::parse_with_options(
            &source,
            ParsingOptions {
                allow_dtd: true,
                ..ParsingOptions::default()
            },
        )
        .with_context(|| format!("parse {path}"))?;
        let mapper = document.root_element();
        if !mapper.has_tag_name("mapper") {
            continue;
        }
        for result_map in mapper
            .children()
            .filter(|element| element.has_tag_name("resultMap"))
        {
            let Some(qualified) = result_map.attribute("type") else {
                continue;
            };
            let Some(record_path) = java_record_path(path, qualified) else {
                continue;
            };
            if !changed.contains(path.as_str()) && !changed.contains(record_path.as_str()) {
                continue;
            }
            let Some(record_source) = read_snapshot_file(&root, Path::new(&record_path)) else {
                continue;
            };
            let Some(fields) = record_fields(&record_source, qualified) else {
                continue;
            };
            for constructor in result_map
                .children()
                .filter(|element| element.has_tag_name("constructor"))
            {
                let arguments: Vec<_> = constructor
                    .children()
                    .filter(|element| element.has_tag_name("arg") || element.has_tag_name("idArg"))
                    .collect();
                if fields.len() != arguments.len() {
                    continue;
                }
                for (argument, field) in arguments.iter().zip(&fields) {
                    if argument
                        .attribute("name")
                        .is_some_and(|name| !name.trim().is_empty())
                    {
                        continue;
                    }
                    let bytes = argument.range();
                    let mut finding = RULE.finding(
                        path, source_lines(&source, &bytes), &source[bytes],
                        format!("Name this mapping argument using the intended component of the Java record `{qualified}`. Positional arguments depend on the record's component order."),
                    );
                    finding.related_locations = Some(vec![Location {
                        path: record_path.clone(),
                        side: Side::New,
                        range: LocationRange {
                            start_line: field.line,
                            ..Default::default()
                        },
                        snippet: field.name.into(),
                    }]);
                    findings.push(finding);
                }
            }
        }
    }
    Ok(findings)
}

fn tracked_paths(root: &Path) -> anyhow::Result<Vec<String>> {
    let output = Command::new("git")
        .current_dir(root)
        .args(["ls-files", "-z"])
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "cannot list tracked MyBatis mapper files: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let paths = String::from_utf8(output.stdout)?;
    Ok(paths.split_terminator('\0').map(str::to_owned).collect())
}

fn java_record_path(mapper: &str, qualified: &str) -> Option<String> {
    qualified.rsplit_once('.')?;
    if !qualified.split('.').all(|name| {
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
    }) {
        return None;
    }
    let (module, _) = mapper.split_once("src/main/resources/")?;
    if !module.is_empty() && !module.ends_with('/') {
        return None;
    }
    Some(format!(
        "{module}src/main/java/{}.java",
        qualified.replace('.', "/")
    ))
}

struct RecordField<'a> {
    name: &'a str,
    line: u32,
}

fn record_fields<'a>(source: &'a str, qualified: &str) -> Option<Vec<RecordField<'a>>> {
    let (package, simple_name) = qualified.rsplit_once('.')?;
    let tree = parser_for(Language::Java)?.parse(source, None)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let declaration = children(root).find(|node| node.kind() == "package_declaration")?;
    let declared_package = children(declaration)
        .find(|node| matches!(node.kind(), "scoped_identifier" | "identifier"))?
        .utf8_text(source.as_bytes())
        .ok()?;
    if package != declared_package {
        return None;
    }
    let record = children(root).find(|node| {
        node.kind() == "record_declaration"
            && node
                .child_by_field_name("name")
                .and_then(|name| name.utf8_text(source.as_bytes()).ok())
                == Some(simple_name)
    })?;
    let parameters = record.child_by_field_name("parameters")?;
    let body = record.child_by_field_name("body")?;
    if children(body).any(|node| node.kind() == "constructor_declaration")
        || children(parameters).any(|node| node.kind() == "spread_parameter")
    {
        return None;
    }
    children(parameters)
        .filter(|node| node.kind() == "formal_parameter")
        .map(|parameter| {
            let name = parameter.child_by_field_name("name")?;
            Some(RecordField {
                name: name.utf8_text(source.as_bytes()).ok()?,
                line: name.start_position().row as u32 + 1,
            })
        })
        .collect()
}

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .collect::<Vec<_>>()
        .into_iter()
}
