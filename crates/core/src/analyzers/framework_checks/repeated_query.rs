use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Location};
use tree_sitter::Node;

use super::Rule;

pub(super) const GO: Rule = Rule {
    id: "go-query-in-loop-through-helper",
    category: "performance",
    subcategories: &["persistence.query-efficiency"],
    title: "Loop calls a database query through a helper",
    message: "This loop calls a resolved helper that issues a database query. Confirm the expected query count and consider fetching a batch outside the loop.",
    reference: "https://go.dev/doc/database/querying",
};

pub(super) const JAVA: Rule = Rule {
    id: "java-query-in-loop-through-helper",
    reference: "https://docs.oracle.com/en/java/javase/25/docs/api/java.sql/java/sql/PreparedStatement.html#executeQuery()",
    ..GO
};

pub(super) const TYPESCRIPT: Rule = Rule {
    id: "typescript-query-in-loop-through-helper",
    reference: "https://node-postgres.com/features/queries",
    ..GO
};

pub(super) fn enclosing_loop<'t>(
    mut node: Node<'t>,
    loop_kinds: &[&str],
    boundary: impl Fn(Node<'_>) -> bool,
) -> Option<Node<'t>> {
    while let Some(parent) = node.parent() {
        if boundary(parent) {
            return None;
        }
        if loop_kinds.contains(&parent.kind()) && parent.child_by_field_name("body") == Some(node) {
            return Some(parent);
        }
        node = parent;
    }
    None
}

pub(super) fn finding(
    rule: &Rule,
    mut call: Location,
    mut loop_site: Location,
    mut query: Location,
) -> AgentFinding {
    call.snippet = "Helper call in loop".into();
    loop_site.snippet = "Loop that repeats the helper call".into();
    query.snippet = "Database query in the resolved helper".into();
    rule.finding(call, vec![loop_site, query])
}

pub(super) fn incomplete(
    rule: &Rule,
    path: &str,
    node: Node<'_>,
    detail: &str,
) -> AnalysisCoverageIssue {
    AnalysisCoverageIssue {
        analyzer: "autoreview-frameworks".into(),
        scope: "rule".into(),
        rule: Some(rule.id.into()),
        reason: "query_helper_unresolved".into(),
        path: Some(path.into()),
        line: Some(node.start_position().row as u32 + 1),
        detail: format!("{path}:{}: {detail}", node.start_position().row + 1),
    }
}
