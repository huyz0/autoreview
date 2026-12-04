use std::collections::{HashMap, HashSet};

use autoreview_schema::{AgentFinding, AnalysisCoverageIssue};
use tree_sitter::Node;

use super::super::repeated_query::{enclosing_loop, finding, incomplete, GO};
use super::super::{children, descendants, location, text};
use super::package::{declaration_names, local_names, package_alias, File};
use super::{package_calls::selector, sql_format::parameters};

pub(super) fn findings(
    files: &[&File],
    paths: &[String],
    partial: bool,
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let mut queries = HashMap::new();
    let mut known = HashSet::new();
    let mut ambiguous = HashSet::new();
    for &file in files {
        for function in file
            .functions()
            .filter(|node| node.kind() == "function_declaration")
        {
            let Some(name) = function.child_by_field_name("name") else {
                continue;
            };
            let name = text(name, &file.source);
            if !known.insert(name) {
                ambiguous.insert(name);
            }
            if let Some(query) = direct_query(file, function) {
                queries.insert(name, (file, query));
            }
        }
    }
    if queries.is_empty() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    for &file in files {
        for function in file.functions() {
            let mut shadowed = local_names(function, &file.source);
            shadowed.extend(
                declaration_names(function)
                    .into_iter()
                    .map(|node| text(node, &file.source)),
            );
            for call in descendants(function).filter(|node| node.kind() == "call_expression") {
                let Some(callee) = call
                    .child_by_field_name("function")
                    .filter(|node| node.kind() == "identifier")
                else {
                    continue;
                };
                let name = text(callee, &file.source);
                let Some(&(helper, query)) = queries.get(name) else {
                    continue;
                };
                if shadowed.contains(name)
                    || !paths
                        .iter()
                        .any(|path| path == &file.path || path == &helper.path)
                {
                    continue;
                }
                let Some(loop_node) = enclosing_loop(call, &["for_statement"], |node| {
                    matches!(
                        node.kind(),
                        "func_literal"
                            | "function_declaration"
                            | "method_declaration"
                            | "go_statement"
                            | "defer_statement"
                    )
                }) else {
                    continue;
                };
                if partial || ambiguous.contains(name) {
                    coverage.push(incomplete(
                        &GO,
                        &file.path,
                        call,
                        "Go query helper has an incomplete or ambiguous package declaration",
                    ));
                    continue;
                }
                hits.push(finding(
                    &GO,
                    location(&file.path, call, &file.source),
                    location(&file.path, loop_node, &file.source),
                    location(&helper.path, query, &helper.source),
                ));
            }
        }
    }
    hits
}

fn direct_query<'t>(file: &'t File, function: Node<'t>) -> Option<Node<'t>> {
    let alias = package_alias(file, "database/sql", "sql")?;
    let list = children(function.child_by_field_name("body")?)
        .find(|node| node.kind() == "statement_list")?;
    let mut statements = children(list).filter(|node| !node.is_extra());
    let statement = statements
        .next()
        .filter(|node| node.kind() == "return_statement")?;
    if statements.next().is_some() {
        return None;
    }
    let expression = statement.named_child(0)?;
    if expression.named_child_count() != 1 {
        return None;
    }
    let query = expression
        .named_child(0)
        .filter(|node| node.kind() == "call_expression")?;
    let (receiver, method) = selector(query.child_by_field_name("function")?, &file.source)?;
    if !matches!(
        method,
        "Query" | "QueryContext" | "QueryRow" | "QueryRowContext"
    ) {
        return None;
    }
    let params = parameters(function, &file.source);
    if params.contains_key(alias) {
        return None;
    }
    let typ = params
        .get(receiver)?
        .child_by_field_name("type")
        .filter(|node| node.kind() == "pointer_type")?
        .named_child(0)?;
    (text(typ.child_by_field_name("package")?, &file.source) == alias
        && matches!(
            text(typ.child_by_field_name("name")?, &file.source),
            "DB" | "Tx" | "Conn" | "Stmt"
        ))
    .then_some(query)
}
