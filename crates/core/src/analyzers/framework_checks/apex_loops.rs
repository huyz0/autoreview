use std::ops::Range;
use std::path::Path;

use autoreview_langsupport::Language;
use autoreview_schema::{
    artifact_config::ArtifactChecksConfig, AgentFinding, AnalysisCoverageIssue, Severity,
};
use tree_sitter::Node;

use super::{children, descendants, location, run_sources, text, Rule};

pub(super) mod platform_calls;

const LIMITS: &str = "https://developer.salesforce.com/docs/platform/apex-dev/references/apex-dev/apex-gov-limits.html";

pub(super) const DML: Rule = Rule {
    id: "apex-native-dml-in-repeated-loop-region",
    category: "performance",
    subcategories: &["performance.database"],
    title: "Apex loop can execute a DML operation repeatedly",
    message: "Collect records during iteration and perform the DML operation in bulk where the transaction allows it.",
    reference: LIMITS,
};

pub(super) const SOQL: Rule = Rule {
    id: "apex-soql-in-repeated-loop-region",
    title: "Apex loop can execute a SOQL query repeatedly",
    message: "Consider loading the records in one bulk SOQL query and reusing the result inside the loop.",
    ..DML
};

pub(super) const SOSL: Rule = Rule {
    id: "apex-sosl-in-repeated-loop-region",
    title: "Apex loop can execute a SOSL search repeatedly",
    message: "Check whether the search can be performed once or batched to preserve the transaction's SOSL budget.",
    ..DML
};

pub(super) const METERED_CALL: Rule = Rule {
    id: "apex-governor-metered-call-in-repeated-loop-region",
    subcategories: &["performance.resource"],
    title: "Apex loop can repeat a call subject to a governor limit",
    message: "Check whether this call can run outside the loop or use a supported bulk operation to preserve the transaction budget.",
    ..DML
};

pub(super) fn run(
    project: &Path,
    changed: &[String],
    config: &ArtifactChecksConfig,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let policies = super::apex_source_policy::Policy::compile(config, coverage);
    run_sources(
        project,
        changed,
        |language| language == Language::Apex,
        |path, source, root, _| {
            if root.has_error() {
                coverage.push(AnalysisCoverageIssue {
                    analyzer: "autoreview-frameworks".into(),
                    reason: "parse_failed".into(),
                    scope: "file".into(),
                    path: Some(path.into()),
                    line: None,
                    rule: None,
                    detail: format!("Could not fully parse Apex syntax in {path}."),
                });
                return Vec::new();
            }
            let platform = platform_calls::PlatformCalls::new(project.join(path), root, source);
            let mut findings = super::apex_contracts::inspect(path, source, root, &platform);
            findings.extend(policies.inspect(path, source, root, &platform));
            findings.extend(descendants(root).filter_map(|operation| {
                let (rule, kind) = match operation.kind() {
                    "dml_expression" => (&DML, "Native Apex DML statement"),
                    "method_invocation" => platform.classify(operation, source)?,
                    "query_expression" => {
                        match children(operation).find(|node| !node.is_extra())?.kind() {
                            "soql_query_body" => (&SOQL, "Apex SOQL query"),
                            "sosl_query_body" => (&SOSL, "Apex SOSL search"),
                            _ => return None,
                        }
                    }
                    _ => return None,
                };
                let loop_node = repeated_in_loop(operation, source)?;
                let mut primary = location(path, operation, source);
                primary.snippet = kind.into();
                let mut related = location(path, loop_node, source);
                related.snippet = "Loop that can repeat the operation".into();
                let mut finding = rule.finding(primary, vec![related]);
                finding.severity = Severity::Info;
                Some(finding)
            }));
            findings
        },
    )
}

fn repeated_in_loop<'tree>(operation: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let bytes = operation.byte_range();
    let mut repeated = None;
    for ancestor in std::iter::successors(operation.parent(), |node| node.parent()) {
        if matches!(
            ancestor.kind(),
            "method_declaration" | "constructor_declaration" | "trigger_declaration"
        ) {
            break;
        }
        if !matches!(
            ancestor.kind(),
            "for_statement" | "enhanced_for_statement" | "while_statement" | "do_statement"
        ) {
            continue;
        }
        let body = ancestor.child_by_field_name("body")?;
        let in_body = contains(body, &bytes);
        let condition = ancestor.child_by_field_name("condition");
        let always_false = condition.is_some_and(|node| false_literal(node, source));
        let count = if ancestor.kind() == "for_statement" {
            small_counting_loop(ancestor, body, source)
        } else {
            None
        };
        if in_body && (count == Some(0) || (always_false && ancestor.kind() != "do_statement")) {
            return None;
        }
        let exit = unconditional_exit(body);
        if in_body && exit.is_some_and(|site| site.end_byte() <= bytes.start) {
            return None;
        }
        let condition_repeats = condition.is_some_and(|node| contains(node, &bytes));
        let mut cursor = ancestor.walk();
        let in_update = ancestor
            .children_by_field_name("update", &mut cursor)
            .any(|node| contains(node, &bytes));
        if !always_false
            && exit.is_none()
            && ((in_body || in_update) && count.is_none() || condition_repeats && count != Some(0))
        {
            repeated.get_or_insert(ancestor);
        }
    }
    repeated
}

fn unconditional_exit(body: Node<'_>) -> Option<Node<'_>> {
    let is_exit = |node: Node<'_>| {
        matches!(
            node.kind(),
            "return_statement" | "break_statement" | "throw_statement"
        )
    };
    if body.kind() != "block" {
        return is_exit(body).then_some(body);
    }
    if descendants(body).any(|node| node.kind() == "continue_statement") {
        return None;
    }
    children(body).find(|node| is_exit(*node))
}

fn contains(node: Node<'_>, region: &Range<usize>) -> bool {
    node.start_byte() <= region.start && region.end <= node.end_byte()
}

fn false_literal(mut node: Node<'_>, source: &str) -> bool {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = children(node).find(|part| !part.is_extra()) else {
            return false;
        };
        node = inner;
    }
    matches!(node.kind(), "false" | "boolean_literal")
        && text(node, source).eq_ignore_ascii_case("false")
}

fn small_counting_loop(loop_node: Node<'_>, body: Node<'_>, source: &str) -> Option<u8> {
    let declaration = single_field(loop_node, "init")?;
    if declaration.kind() != "local_variable_declaration"
        || !text(declaration.child_by_field_name("type")?, source).eq_ignore_ascii_case("integer")
    {
        return None;
    }
    let binding = single_field(declaration, "declarator")?;
    let name = text(binding.child_by_field_name("name")?, source);
    let initial = integer(binding.child_by_field_name("value")?, source)?;
    let test = loop_node.child_by_field_name("condition")?;
    if writes_binding(test, name, source) {
        return None;
    }
    let count = upper_iteration_bound(test, name, initial, source)?;
    if count <= 0 {
        return Some(0);
    }
    if count != 1 || initial == i32::MAX {
        return None;
    }
    let update = single_field(loop_node, "update")?;
    let operand = update.child_by_field_name("operand")?;
    if update.kind() != "update_expression"
        || operand.kind() != "identifier"
        || !text(operand, source).eq_ignore_ascii_case(name)
        || text(update.child_by_field_name("operator")?, source) != "++"
        || writes_binding(body, name, source)
    {
        return None;
    }
    Some(1)
}

fn upper_iteration_bound(
    condition: Node<'_>,
    name: &str,
    initial: i32,
    source: &str,
) -> Option<i64> {
    if condition.kind() == "parenthesized_expression" {
        let inner = children(condition).find(|node| !node.is_extra())?;
        return upper_iteration_bound(inner, name, initial, source);
    }
    let operator = text(condition.child_by_field_name("operator")?, source);
    let left = condition.child_by_field_name("left")?;
    let right = condition.child_by_field_name("right")?;
    if operator == "&&" {
        return [left, right]
            .into_iter()
            .filter_map(|clause| upper_iteration_bound(clause, name, initial, source))
            .min();
    }
    if left.kind() != "identifier" || !text(left, source).eq_ignore_ascii_case(name) {
        return None;
    }
    let difference = i64::from(integer(right, source)?) - i64::from(initial);
    match operator {
        "<" => Some(difference),
        "<=" => Some(difference + 1),
        _ => None,
    }
}

fn writes_binding(root: Node<'_>, name: &str, source: &str) -> bool {
    descendants(root).any(|node| {
        let written = match node.kind() {
            "update_expression" => node.child_by_field_name("operand"),
            "assignment_expression" => node.child_by_field_name("left"),
            _ => None,
        };
        written.is_some_and(|node| {
            node.kind() == "identifier" && text(node, source).eq_ignore_ascii_case(name)
        })
    })
}

fn single_field<'tree>(node: Node<'tree>, field: &str) -> Option<Node<'tree>> {
    let mut cursor = node.walk();
    let mut selected = node.children_by_field_name(field, &mut cursor);
    let first = selected.next()?;
    selected.next().is_none().then_some(first)
}

fn integer(node: Node<'_>, source: &str) -> Option<i32> {
    matches!(
        node.kind(),
        "int" | "integer_literal" | "decimal_integer_literal"
    )
    .then(|| text(node, source).parse().ok())
    .flatten()
}
