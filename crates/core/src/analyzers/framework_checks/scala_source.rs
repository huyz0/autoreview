use std::path::Path;

use autoreview_langsupport::Language;
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Severity};
use tree_sitter::Node;

use super::{children, descendants, location, run_sources, text, Rule};
use crate::analyzers::artifact_policy::compile_policy_paths;

pub(super) const INDEX_BOUND: Rule = Rule {
    id: "scala-index-of-impossible-bound",
    category: "correctness",
    subcategories: &["logic.conditions"],
    title: "Scala indexOf cannot reach the tested position",
    message: "The stock receiver cannot return an index at this threshold. Check the intended position or use a full membership test when position is irrelevant.",
    reference: "https://www.scala-lang.org/api/2.13.16/scala/collection/SeqOps.html#indexOf[B%3E:A](elem:B,from:Int):Int",
};
pub(super) const COMPILER_DIAGNOSTICS: Rule = Rule {
    id: "scala-compile-diagnostics-policy",
    category: "correctness",
    subcategories: &["correctness.configuration"],
    title: "Selected Scala compile scope enables verbose compiler diagnostics",
    message: "Remove the debug compiler switch from this selected build role, or enable it only in a deliberately diagnostic build.",
    reference: "https://docs.scala-lang.org/overviews/compiler-options/index.html",
};

pub(super) fn run(
    project: &Path,
    changed: &[String],
    diagnostic_scopes: &[String],
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let diagnostics = compile_policy_paths(diagnostic_scopes)
        .map_err(|error| {
            coverage.push(AnalysisCoverageIssue {
                analyzer: "autoreview-frameworks".into(),
                reason: "invalid_policy_glob".into(),
                scope: "rule".into(),
                path: Some(".autoreview/config.yaml".into()),
                line: None,
                rule: Some(COMPILER_DIAGNOSTICS.id.into()),
                detail: format!(
                    "Could not apply artifactChecks.scalaCompileDiagnosticsPaths: {error}"
                ),
            });
        })
        .ok();
    run_sources(
        project,
        changed,
        |language| language == Language::Scala,
        |path, source, root, _| {
            let is_build = path.ends_with(".sbt");
            if is_build
                && !diagnostics
                    .as_ref()
                    .is_some_and(|matcher| matcher.is_match(path))
            {
                return Vec::new();
            }
            if root.has_error() {
                coverage.push(AnalysisCoverageIssue {
                    analyzer: "autoreview-frameworks".into(),
                    reason: "parse_failed".into(),
                    scope: "file".into(),
                    path: Some(path.into()),
                    line: None,
                    rule: Some(
                        if is_build {
                            COMPILER_DIAGNOSTICS.id
                        } else {
                            INDEX_BOUND.id
                        }
                        .into(),
                    ),
                    detail: format!("Could not fully parse Scala syntax in {path}."),
                });
                return Vec::new();
            }
            if is_build {
                return compiler_diagnostics(path, source, root)
                    .into_iter()
                    .collect();
            }
            let stock_list = imported_stock_list(source, root);
            let stock_string = !descendants(root).any(|node| {
                declares(source, node, &["String"])
                    || (node.kind() == "import_declaration"
                        && text(node, source).contains("String"))
            });
            descendants(root)
                .filter(|node| node.kind() == "infix_expression")
                .filter_map(|condition| {
                    index_bound(path, source, condition, stock_list, stock_string)
                })
                .collect()
        },
    )
}

fn index_bound(
    path: &str,
    source: &str,
    condition: Node<'_>,
    stock_list: bool,
    stock_string: bool,
) -> Option<AgentFinding> {
    let (left, operator, right) = infix(condition, source)?;
    if !matches!(operator, ">" | ">=") || right.kind() != "integer_literal" {
        return None;
    }
    let threshold = text(right, source).parse::<i64>().ok()?;
    let function = left.child_by_field_name("function")?;
    let method = function.child_by_field_name("field")?;
    if text(method, source) != "indexOf" {
        return None;
    }
    let receiver = function.child_by_field_name("value")?;
    let arguments = left.child_by_field_name("arguments")?;
    let mut args = children(arguments).filter(|node| !node.is_extra());
    let needle = args.next()?;
    if args
        .next()
        .is_some_and(|start| start.kind() != "integer_literal")
        || args.next().is_some()
    {
        return None;
    }
    let (maximum, evidence) =
        if let Some(string) = string_origin(source, condition, receiver, stock_string) {
            let haystack = unescaped_string(string, source)?;
            let needle = unescaped_string(needle, source)?;
            let maximum = i64::try_from(haystack.encode_utf16().count()).ok()?
                - i64::try_from(needle.encode_utf16().count()).ok()?;
            (maximum.max(-1), string)
        } else if receiver.kind() == "call_expression" {
            let constructor = receiver.child_by_field_name("function")?;
            let name = text(constructor, source);
            if name != "_root_.scala.collection.immutable.List" && !(stock_list && name == "List") {
                return None;
            }
            let values = receiver.child_by_field_name("arguments")?;
            let mut count = 0i64;
            for item in children(values).filter(|node| !node.is_extra()) {
                if unescaped_string(item, source).is_none() && item.kind() != "integer_literal" {
                    return None;
                }
                count += 1;
            }
            (count - 1, receiver)
        } else {
            return None;
        };
    if maximum > threshold || (maximum == threshold && operator == ">=") {
        return None;
    }
    Some(INDEX_BOUND.finding(
        location(path, condition, source),
        vec![location(path, evidence, source)],
    ))
}

fn string_origin<'tree>(
    source: &str,
    condition: Node<'tree>,
    receiver: Node<'tree>,
    stock_string: bool,
) -> Option<Node<'tree>> {
    if receiver.kind() == "string" {
        return Some(receiver);
    }
    if receiver.kind() != "identifier" {
        return None;
    }
    let mut statement = condition;
    while let Some(parent) = statement.parent() {
        if parent.kind() == "parenthesized_expression"
            || (parent.kind() == "if_expression"
                && parent.child_by_field_name("condition") == Some(statement))
        {
            statement = parent;
        } else {
            break;
        }
    }
    if !statement
        .parent()
        .is_some_and(|block| matches!(block.kind(), "block" | "indented_block"))
    {
        return None;
    }
    let previous = std::iter::successors(statement.prev_named_sibling(), |node| {
        node.prev_named_sibling()
    })
    .find(|node| !node.is_extra())?;
    if previous.kind() != "val_definition" {
        return None;
    }
    let name = previous.child_by_field_name("pattern")?;
    let value = previous.child_by_field_name("value")?;
    if let Some(annotation) = previous.child_by_field_name("type") {
        let ty = text(annotation, source);
        if ty != "_root_.java.lang.String" && !(stock_string && ty == "String") {
            return None;
        }
    }
    (name.kind() == "identifier"
        && text(name, source) == text(receiver, source)
        && value.kind() == "string")
        .then_some(value)
}

fn imported_stock_list(source: &str, root: Node<'_>) -> bool {
    let mut explicit = false;
    for node in descendants(root) {
        if node.kind() != "import_declaration" {
            if declares(source, node, &["List", "scala"]) {
                return false;
            }
            continue;
        }
        let name: String = text(node, source)
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        let stock = name == "importscala.collection.immutable.List"
            || name
                .strip_prefix("importscala.collection.immutable.{")
                .and_then(|members| members.strip_suffix('}'))
                .is_some_and(|members| members.split(',').any(|member| member == "List"));
        if stock && node.parent() == Some(root) {
            explicit = true;
        } else if name.contains("List") || name.ends_with(['_', '*']) || name.contains('{') {
            return false;
        }
    }
    explicit
}

fn declares(source: &str, node: Node<'_>, names: &[&str]) -> bool {
    node.child_by_field_name("name")
        .or_else(|| node.child_by_field_name("pattern"))
        .is_some_and(|name| names.contains(&text(name, source)))
}

fn compiler_diagnostics(path: &str, source: &str, root: Node<'_>) -> Option<AgentFinding> {
    if descendants(root).any(|node| {
        declares(
            source,
            node,
            &["Seq", "List", "Vector", "Compile", "ThisBuild"],
        ) || (node.kind() == "import_declaration"
            && ["Seq", "List", "Vector", "Compile", "ThisBuild", "_", "*"]
                .iter()
                .any(|name| text(node, source).contains(name)))
    }) {
        return None;
    }
    let mut version = None;
    let mut switches = Vec::new();
    for node in children(root).filter(|node| !node.is_extra()) {
        let Some((setting, operator, value)) = infix(node, source) else {
            if mentions_settings(node, source) {
                return None;
            }
            continue;
        };
        if scoped_key(setting, source, "ThisBuild", "scalaVersion") && operator == ":=" {
            if version
                .replace((unescaped_string(value, source)?, value))
                .is_some()
            {
                return None;
            }
            continue;
        }
        if !scoped_key(setting, source, "Compile", "scalacOptions") {
            if mentions_settings(node, source)
                && text(setting, source) != "scalacOptions"
                && !scoped_key(setting, source, "Test", "scalacOptions")
            {
                return None;
            }
            continue;
        }
        let values = match operator {
            ":=" | "++=" | "--=" => literal_options(value, source)?,
            "+=" | "-=" => vec![(unescaped_string(value, source)?, value)],
            _ => return None,
        };
        match operator {
            ":=" => switches = values,
            "+=" | "++=" => switches.extend(values),
            "-=" | "--=" => switches
                .retain(|(existing, _)| !values.iter().any(|(removed, _)| existing == removed)),
            _ => return None,
        }
    }
    let (version, version_node) = version?;
    let patch = version.strip_prefix("2.13.")?;
    if patch.is_empty() || !patch.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let (_, flag) = switches
        .iter()
        .find(|(flag, _)| matches!(*flag, "-Vdebug" | "-Ydebug"))?;
    let mut finding = COMPILER_DIAGNOSTICS.finding(
        location(path, *flag, source),
        vec![location(path, version_node, source)],
    );
    finding.severity = Severity::Info;
    Some(finding)
}

fn literal_options<'source, 'tree>(
    value: Node<'tree>,
    source: &'source str,
) -> Option<Vec<(&'source str, Node<'tree>)>> {
    if value.kind() != "call_expression" {
        return None;
    }
    let constructor = text(value.child_by_field_name("function")?, source);
    if !matches!(constructor, "Seq" | "List" | "Vector") {
        return None;
    }
    let arguments = value.child_by_field_name("arguments")?;
    children(arguments)
        .filter(|node| !node.is_extra())
        .map(|option| Some((unescaped_string(option, source)?, option)))
        .collect()
}

fn mentions_settings(node: Node<'_>, source: &str) -> bool {
    descendants(node).any(|node| {
        node.kind() == "identifier"
            && matches!(text(node, source), "scalacOptions" | "scalaVersion")
    })
}

fn scoped_key(node: Node<'_>, source: &str, scope: &str, key: &str) -> bool {
    infix(node, source).is_some_and(|(left, op, right)| {
        op == "/"
            && left.kind() == "identifier"
            && right.kind() == "identifier"
            && text(left, source) == scope
            && text(right, source) == key
    })
}

fn infix<'tree, 'source>(
    node: Node<'tree>,
    source: &'source str,
) -> Option<(Node<'tree>, &'source str, Node<'tree>)> {
    if node.kind() != "infix_expression" {
        return None;
    }
    Some((
        node.child_by_field_name("left")?,
        text(node.child_by_field_name("operator")?, source),
        node.child_by_field_name("right")?,
    ))
}

fn unescaped_string<'source>(node: Node<'_>, source: &'source str) -> Option<&'source str> {
    if node.kind() != "string" {
        return None;
    }
    let raw = text(node, source).strip_prefix('"')?.strip_suffix('"')?;
    (!raw.contains(['\\', '"', '\r', '\n'])).then_some(raw)
}
