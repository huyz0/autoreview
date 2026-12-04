use std::{collections::HashMap, path::Path};

use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, LocationRange};
use tree_sitter::{Node, Parser};

use super::artifact_policy::{read_snapshot_file, Rule};

pub(super) const SECURE_PARAMETER: Rule = Rule {
    id: "bicep-secure-parameter-for-secrets",
    category: "security",
    subcategory: "secrets.configuration",
    tool: "autoreview-bicep",
    title: "Bicep parameter with a sensitive name lacks a secure declaration",
    reference: "https://learn.microsoft.com/en-us/azure/azure-resource-manager/bicep/linter-rule-secure-secrets-in-parameters",
    enabled_by: "Changed Bicep templates",
};

#[derive(Default)]
pub struct Review {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

pub fn run(root: &Path, paths: &[String]) -> Review {
    let mut review = Review::default();
    let mut bicep = paths
        .iter()
        .filter(|path| path.ends_with(".bicep"))
        .peekable();
    if bicep.peek().is_none() {
        return review;
    }
    let mut parser = Parser::new();
    let parser_ready = parser
        .set_language(&tree_sitter_bicep::LANGUAGE.into())
        .is_ok();
    let root = root.canonicalize().ok();
    for path in bicep {
        let source_path = Path::new(path);
        if root.as_ref().is_some_and(|root| {
            root.join(source_path)
                .symlink_metadata()
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        }) {
            continue;
        }
        if !parser_ready {
            review.incomplete(
                path,
                "parser_unavailable",
                "The Bicep parser could not load.",
            );
            continue;
        }
        let Some(source) = root
            .as_ref()
            .and_then(|root| read_snapshot_file(root, source_path))
        else {
            review.incomplete(
                path,
                "read_failed",
                "Could not read a regular Bicep source file.",
            );
            continue;
        };
        let Some(tree) = parser
            .parse(&source, None)
            .filter(|tree| !tree.root_node().has_error())
        else {
            review.incomplete(
                path,
                "parse_error",
                "The Bicep source could not be parsed completely.",
            );
            continue;
        };
        review
            .findings
            .extend(inspect(path, &source, tree.root_node()));
    }
    review
}

impl Review {
    fn incomplete(&mut self, path: &str, reason: &str, message: &str) {
        self.coverage.push(AnalysisCoverageIssue {
            analyzer: SECURE_PARAMETER.tool.into(),
            reason: reason.into(),
            scope: "file".into(),
            path: Some(path.into()),
            line: None,
            rule: Some(SECURE_PARAMETER.id.into()),
            detail: format!("{message} File: {path}"),
        });
    }
}

fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let bare_secure = !children(root).any(|node| {
        matches!(
            node.kind(),
            "user_defined_function" | "import_functionality"
        ) && children(node).any(|name| spelling(name, source).eq_ignore_ascii_case("secure"))
    });
    let mut aliases = HashMap::new();
    let mut parameters = Vec::new();
    let mut decorated = false;
    for node in children(root) {
        if node.kind() == "decorators" {
            decorated |= children(node).any(|item| secure_decorator(item, source, bare_secure));
            continue;
        }
        let secure = std::mem::take(&mut decorated);
        if matches!(node.kind(), "type_declaration" | "parameter_declaration") {
            let mut parts = children(node);
            let Some((name, ty)) = parts.next().zip(parts.next()) else {
                continue;
            };
            if node.kind() == "type_declaration" {
                let key = spelling(name, source).to_ascii_lowercase();
                aliases
                    .entry(key)
                    .and_modify(|alias| *alias = None)
                    .or_insert(Some((ty, secure)));
            } else if !secure && sensitive_name(spelling(name, source)) {
                parameters.push((name, ty));
            }
        }
    }
    parameters
        .into_iter()
        .filter(|(_, ty)| resolved_security(*ty, source, &aliases) == Some(false))
        .map(|(name, _)| {
            let line = name.start_position().row as u32 + 1;
            SECURE_PARAMETER.finding(
                path,
                LocationRange {
                    start_line: line,
                    end_line: Some(line),
                    start_col: Some(name.start_position().column as u32 + 1),
                    end_col: Some(name.end_position().column as u32 + 1),
                },
                spelling(name, source),
                "Protect this sensitive string or object parameter with @secure() or a secure type.".into(),
            )
        })
        .collect()
}

fn resolved_security<'tree>(
    mut ty: Node<'tree>,
    source: &str,
    aliases: &HashMap<String, Option<(Node<'tree>, bool)>>,
) -> Option<bool> {
    let mut secure = false;
    for _ in 0..9 {
        if ty.kind() == "type" {
            ty = children(ty).next()?;
        }
        let name = spelling(ty, source);
        if ty.kind() == "object" || matches!(name, "string" | "object") {
            return Some(secure);
        }
        if ty.kind() != "identifier" {
            return None;
        }
        let (alias, protected) = aliases.get(&name.to_ascii_lowercase()).copied().flatten()?;
        ty = alias;
        secure |= protected;
    }
    None
}

fn secure_decorator(decorator: Node<'_>, source: &str, bare_secure: bool) -> bool {
    children(decorator).next().is_some_and(|call| {
        call.child_by_field_name("arguments")
            .is_some_and(|arguments| children(arguments).next().is_none())
            && call
                .child_by_field_name("function")
                .is_some_and(|function| {
                    if function.kind() == "identifier" {
                        return bare_secure
                            && spelling(function, source).eq_ignore_ascii_case("secure");
                    }
                    function.kind() == "member_expression"
                        && function
                            .children(&mut function.walk())
                            .any(|part| part.kind() == ".")
                        && function.child_by_field_name("object").is_some_and(|owner| {
                            owner.kind() == "identifier"
                                && spelling(owner, source).eq_ignore_ascii_case("sys")
                        })
                        && function
                            .child_by_field_name("property")
                            .is_some_and(|name| {
                                spelling(name, source).eq_ignore_ascii_case("secure")
                            })
                })
    })
}

fn sensitive_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name != "keyvaultsecretname"
        && ["password", "secret", "token"]
            .iter()
            .any(|term| name.contains(term))
}

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.named_child_count())
        .filter_map(move |index| node.named_child(index as u32))
        .filter(|child| !child.is_extra())
}

fn spelling<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    &source[node.byte_range()]
}
