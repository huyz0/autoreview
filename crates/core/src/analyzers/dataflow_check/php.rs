use std::collections::HashSet;

use autoreview_dataflow::{lower::php, taint};
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue};
use tree_sitter::{Node, Tree};

use super::{dsl::taint_finding, taint_rules::TaintRuleDef};

pub(super) fn run(
    path: &str,
    source: &str,
    tree: &Tree,
    rules: &[TaintRuleDef],
) -> (Vec<AgentFinding>, Vec<AnalysisCoverageIssue>) {
    if !php::has_request_input(source) {
        return (Vec::new(), Vec::new());
    }
    let rules: Vec<_> = rules
        .iter()
        .filter(|rule| rule.language == "Php" && rule.spec.matches_sink(php::OUTPUT))
        .collect();
    if rules.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let root = tree.root_node();
    let mut shadowed_functions = HashSet::new();
    let mut function_imports = false;
    let mut scopes = vec![root];
    for node in walk(root, true) {
        match node.kind() {
            "function_definition" => {
                if let Some(name) = node.child_by_field_name("name") {
                    shadowed_functions.insert(text(name, source).to_ascii_lowercase());
                }
                scopes.extend(node.child_by_field_name("body"));
            }
            "method_declaration" | "anonymous_function" => {
                scopes.extend(node.child_by_field_name("body"));
            }
            "namespace_use_declaration" if walk(node, true).any(is_function_import) => {
                function_imports = true;
            }
            _ => {}
        }
    }
    let resolve = |name: &str| {
        let name = name.to_ascii_lowercase();
        let unqualified = name.strip_prefix('\\').unwrap_or(&name);
        if !name.starts_with('\\') && (function_imports || shadowed_functions.contains(unqualified))
        {
            return None;
        }
        match unqualified {
            "htmlspecialchars" | "htmlentities" => Some("php.html.escape"),
            "isset" | "empty" | "str_contains" => Some("php.boolean"),
            "trim" | "ltrim" | "rtrim" => Some(php::TRIM),
            _ => None,
        }
    };
    let mut findings = Vec::new();
    let mut coverage = Vec::new();
    for scope in scopes {
        if !scope_may_emit_request_input(scope, source) {
            continue;
        }
        let (cfg, unsupported) = php::lower(source.as_bytes(), scope, resolve);
        for rule in &rules {
            coverage.extend(unsupported.iter().map(|line| AnalysisCoverageIssue {
                analyzer: "dataflow".into(),
                reason: "unsupported_php_flow".into(),
                scope: "file".into(),
                path: Some(path.into()),
                line: Some(*line),
                rule: Some(rule.id.clone()),
                detail: "PHP dataflow could not analyze this statement or a later value on its path.".into(),
            }));
            let hits = taint::check_with_parameters(&rule.spec, &cfg, &[], php::TEMPORARY_PREFIX);
            findings.extend(hits.iter().map(|hit| taint_finding(path, rule, hit)));
        }
    }
    (findings, coverage)
}

fn scope_may_emit_request_input(scope: Node<'_>, source: &str) -> bool {
    let mut has_input = false;
    let mut has_output = false;
    for node in walk(scope, false) {
        match node.kind() {
            "echo_statement" | "print_intrinsic" => has_output = true,
            "variable_name" if php::is_request_input(text(node, source)) => has_input = true,
            _ => {}
        }
        if has_input && has_output {
            return true;
        }
    }
    false
}

fn walk(root: Node<'_>, enter_functions: bool) -> impl Iterator<Item = Node<'_>> {
    let mut pending = vec![root];
    std::iter::from_fn(move || {
        let node = pending.pop()?;
        if enter_functions
            || !matches!(
                node.kind(),
                "function_definition"
                    | "method_declaration"
                    | "anonymous_function"
                    | "arrow_function"
            )
        {
            pending.extend(
                (0..node.named_child_count())
                    .rev()
                    .filter_map(|index| node.named_child(index as u32))
                    .filter(|child| !child.is_extra()),
            );
        }
        Some(node)
    })
}

fn is_function_import(node: Node<'_>) -> bool {
    node.child_by_field_name("type")
        .is_some_and(|kind| kind.kind() == "function")
}

fn text<'source>(node: Node<'_>, source: &'source str) -> &'source str {
    node.utf8_text(source.as_bytes()).unwrap_or_default()
}
