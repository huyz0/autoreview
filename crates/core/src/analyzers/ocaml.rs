use std::{collections::HashSet, path::Path};

use anyhow::{Context, Result};
use autoreview_langsupport::{language_for_path, parser_for, Language};
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue};
use tree_sitter::Node;

use super::artifact_policy::{read_snapshot_file, source_lines, Rule};
use super::framework_checks::{children, descendants, text};

const TOOL: &str = "autoreview-ocaml";
const BOOLEAN: Rule = Rule {
    id: "ocaml-comparison-equivalent-to-boolean",
    category: "correctness",
    subcategory: "logic.boolean",
    tool: TOOL,
    title: "Comparison is equivalent to its Boolean operand",
    reference: "https://ocaml.org/manual/5.3/expr.html",
    enabled_by: "OCaml source",
};
const NEGATION: Rule = Rule {
    id: "ocaml-comparison-equivalent-to-negation",
    title: "Comparison is equivalent to negating its Boolean operand",
    ..BOOLEAN
};
const UNIT_ELSE: Rule = Rule {
    id: "ocaml-useless-unit-else",
    title: "Explicit unit else branch is redundant",
    ..BOOLEAN
};
const UNIT_THEN: Rule = Rule {
    id: "ocaml-if-with-unit-then",
    title: "Only the else branch performs work",
    ..BOOLEAN
};
const SAME_BRANCHES: Rule = Rule {
    id: "ocaml-if-with-identical-branches",
    title: "Both if branches contain the same expression",
    ..BOOLEAN
};
const IDENTITY_LET: Rule = Rule {
    id: "ocaml-let-returns-bound-value",
    subcategory: "language.local-binding",
    title: "Local let immediately returns the bound value",
    ..BOOLEAN
};
const INCREMENT: Rule = Rule {
    id: "ocaml-reference-increment",
    subcategory: "language.reference",
    title: "Reference update increments the same value",
    ..BOOLEAN
};
const DECREMENT: Rule = Rule {
    id: "ocaml-reference-decrement",
    title: "Reference update decrements the same value",
    ..INCREMENT
};

pub(super) const RULES: [&Rule; 8] = [
    &BOOLEAN,
    &NEGATION,
    &UNIT_ELSE,
    &UNIT_THEN,
    &SAME_BRANCHES,
    &IDENTITY_LET,
    &INCREMENT,
    &DECREMENT,
];

#[derive(Default)]
pub struct Review {
    pub findings: Vec<AgentFinding>,
    pub coverage: Vec<AnalysisCoverageIssue>,
}

pub fn is_target(path: &str) -> bool {
    grammar(path).is_some()
}

fn grammar(path: &str) -> Option<Language> {
    language_for_path(Path::new(path))
        .filter(|language| matches!(language, Language::Ocaml | Language::OcamlInterface))
}

pub fn run(root: &Path, paths: &[String]) -> Result<Review> {
    let mut files = paths
        .iter()
        .filter_map(|path| grammar(path).map(|language| (path, language)))
        .peekable();
    let mut result = Review::default();
    if files.peek().is_none() {
        return Ok(result);
    }
    let root = root.canonicalize()?;
    let mut implementation = None;
    let mut interface = None;
    for (path, language) in files {
        let Some(source) = read_snapshot_file(&root, Path::new(path)) else {
            result.coverage.push(issue(
                path,
                "read_failed",
                None,
                "Could not read OCaml source",
            ));
            continue;
        };
        let cache = if language == Language::Ocaml {
            &mut implementation
        } else {
            &mut interface
        };
        if cache.is_none() {
            *cache = parser_for(language);
        }
        let parser = cache.as_mut().context("could not load the OCaml grammar")?;
        let tree = parser.parse(&source, None);
        if let Some(tree) = tree.filter(|tree| !tree.root_node().has_error()) {
            inspect(path, &source, tree.root_node(), &mut result.findings);
        } else {
            result.coverage.push(issue(
                path,
                "parse_failed",
                None,
                "Could not fully parse OCaml source",
            ));
        }
    }
    Ok(result)
}

fn issue(path: &str, reason: &str, line: Option<u32>, detail: &str) -> AnalysisCoverageIssue {
    AnalysisCoverageIssue {
        analyzer: TOOL.into(),
        reason: reason.into(),
        scope: "file".into(),
        path: Some(path.into()),
        line,
        rule: None,
        detail: format!("{detail} in {path}."),
    }
}

fn inspect(path: &str, source: &str, root: Node<'_>, findings: &mut Vec<AgentFinding>) {
    let mut reopened = false;
    let mut rebound = HashSet::new();
    for node in descendants(root) {
        match node.kind() {
            "open_module" | "include_module" | "local_open_expression" => reopened = true,
            "parenthesized_operator" => {
                rebound.extend(parts(node).map(|operator| text(operator, source)))
            }
            _ => {}
        }
    }
    let standard =
        |operators: &[&str]| !reopened && operators.iter().all(|op| !rebound.contains(op));
    let compare = standard(&["=", "==", "!=", "<>"]);
    let update = standard(&[":=", "!", "+", "-"]);
    for node in descendants(root) {
        let hit = match node.kind() {
            "if_expression" => conditional(node, source),
            "let_expression" => identity_let(node, source),
            "infix_expression" => {
                let comparison = if compare {
                    boolean_comparison(node, source)
                } else {
                    None
                };
                comparison.or_else(|| {
                    if update {
                        reference_update(node, source)
                    } else {
                        None
                    }
                })
            }
            _ => None,
        };
        if let Some((rule, message)) = hit {
            if within_extension(node) {
                continue;
            }
            let snippet = text(node, source).lines().next().unwrap_or_default();
            findings.push(rule.finding(
                path,
                source_lines(source, &node.byte_range()),
                snippet,
                message.into(),
            ));
        }
    }
}

type Hit = (&'static Rule, &'static str);

fn boolean_comparison(node: Node<'_>, source: &str) -> Option<Hit> {
    let right = node.child_by_field_name("right")?;
    if right.kind() != "boolean" {
        return None;
    }
    match (field(node, "operator", source)?, text(right, source)) {
        ("=" | "==", "true") | ("!=" | "<>", "false") => {
            Some((&BOOLEAN, "Use the Boolean expression directly."))
        }
        ("=" | "==", "false") | ("!=" | "<>", "true") => {
            Some((&NEGATION, "Use the negation of the Boolean expression."))
        }
        _ => None,
    }
}

fn conditional(node: Node<'_>, source: &str) -> Option<Hit> {
    let branch = |kind| {
        parts(node)
            .find(|child| child.kind() == kind)?
            .child_by_field_name("expression")
    };
    let yes = branch("then_clause")?;
    let no = branch("else_clause")?;
    if text(yes, source) == text(no, source) {
        if descendants(yes).any(|part| {
            part.kind() == "value_name"
                && matches!(
                    text(part, source),
                    "__LINE__"
                        | "__LINE_OF__"
                        | "__LOC__"
                        | "__LOC_OF__"
                        | "__POS__"
                        | "__POS_OF__"
                )
        }) {
            return None;
        }
        return Some((&SAME_BRANCHES, "Consider factoring out the shared expression. Preserve evaluation of the condition if it can have effects or fail."));
    }
    match (yes.kind(), no.kind()) {
        (_, "unit") => Some((&UNIT_ELSE, "Omit the explicit else () branch.")),
        ("unit", _) => Some((
            &UNIT_THEN,
            "Consider negating the condition and putting the work in the then branch.",
        )),
        _ => None,
    }
}

fn identity_let(node: Node<'_>, source: &str) -> Option<Hit> {
    let mut expression = parts(node);
    let definition = expression.next()?;
    let body = expression.next()?;
    if expression.next().is_some()
        || definition.kind() != "value_definition"
        || definition.child(0)?.kind() != "let"
    {
        return None;
    }
    let mut cursor = definition.walk();
    if definition
        .children(&mut cursor)
        .any(|child| child.kind() == "rec")
    {
        return None;
    }
    let mut definitions = parts(definition);
    let binding = definitions.next()?;
    if definitions.next().is_some()
        || binding.kind() != "let_binding"
        || parts(binding).count() != 2
    {
        return None;
    }
    let declared = binding.child_by_field_name("pattern")?;
    let used = simple_value(body)?;
    (declared.kind() == "value_name" && text(declared, source) == text(used, source)).then_some((
        &IDENTITY_LET,
        "Consider using the bound expression directly if its type and evaluation are preserved.",
    ))
}

fn reference_update(node: Node<'_>, source: &str) -> Option<Hit> {
    if field(node, "operator", source)? != ":=" {
        return None;
    }
    let target = simple_value(node.child_by_field_name("left")?)?;
    let rhs = node.child_by_field_name("right")?;
    if rhs.kind() != "infix_expression" || field(rhs, "right", source)? != "1" {
        return None;
    }
    let read = rhs.child_by_field_name("left")?;
    if read.kind() != "prefix_expression" || field(read, "operator", source)? != "!" {
        return None;
    }
    let input = simple_value(read.child_by_field_name("expression")?)?;
    if text(input, source) != text(target, source) {
        return None;
    }
    match field(rhs, "operator", source)? {
        "+" => Some((
            &INCREMENT,
            "Consider the standard-library incr on the same reference.",
        )),
        "-" => Some((
            &DECREMENT,
            "Consider the standard-library decr on the same reference.",
        )),
        _ => None,
    }
}

fn simple_value(node: Node<'_>) -> Option<Node<'_>> {
    let mut segments = parts(node);
    let name = segments.next()?;
    (node.kind() == "value_path" && name.kind() == "value_name" && segments.next().is_none())
        .then_some(name)
}

fn parts(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|child| child.kind() != "comment")
}

fn within_extension(node: Node<'_>) -> bool {
    std::iter::successors(Some(node), Node::parent).any(|ancestor| {
        matches!(
            ancestor.kind(),
            "extension" | "item_extension" | "quoted_extension"
        ) || parts(ancestor).any(|part| part.kind() == "attribute_id")
    })
}

fn field<'source>(node: Node<'_>, name: &str, source: &'source str) -> Option<&'source str> {
    node.child_by_field_name(name)
        .map(|child| text(child, source))
}
