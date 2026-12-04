use std::collections::{HashMap, HashSet};

use autoreview_schema::{AgentFinding, AnalysisCoverageIssue};
use tree_sitter::Node;

use super::super::repeated_query::{enclosing_loop, finding, incomplete, returned_expression, GO};
use super::super::{children, descendants, location, text};
use super::package::{declaration_names, functions, local_names, package_alias, File};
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
    for (name, file, function) in functions(files) {
        if !known.insert(name) {
            ambiguous.insert(name);
        }
        if let Some(query) = direct_query(file, function) {
            queries.insert(name, (file, query));
        }
    }
    if queries.is_empty() {
        return Vec::new();
    }
    files
        .iter()
        .flat_map(|&file| {
            loop_calls(file).map(move |(name, call, loop_node)| (file, name, call, loop_node))
        })
        .filter_map(|(file, name, call, loop_node)| {
            let &(helper, query) = queries.get(name)?;
            if !paths
                .iter()
                .any(|path| path == &file.path || path == &helper.path)
            {
                return None;
            }
            if partial || ambiguous.contains(name) {
                coverage.push(incomplete(
                    &GO,
                    &file.path,
                    call,
                    "Go query helper has an incomplete or ambiguous package declaration",
                ));
                return None;
            }
            Some(finding(
                &GO,
                location(&file.path, call, &file.source),
                location(&file.path, loop_node, &file.source),
                location(&helper.path, query, &helper.source),
            ))
        })
        .collect()
}

fn loop_calls(file: &File) -> impl Iterator<Item = (&str, Node<'_>, Node<'_>)> {
    file.functions().flat_map(move |function| {
        let mut shadowed = local_names(function, &file.source);
        shadowed.extend(
            declaration_names(function)
                .into_iter()
                .map(|node| text(node, &file.source)),
        );
        descendants(function).filter_map(move |call| {
            if call.kind() != "call_expression" {
                return None;
            }
            let callee = call
                .child_by_field_name("function")
                .filter(|node| node.kind() == "identifier")?;
            let name = text(callee, &file.source);
            if shadowed.contains(name) {
                return None;
            }
            let loop_node = enclosing_loop(call, &["for_statement"], |node| {
                matches!(
                    node.kind(),
                    "func_literal"
                        | "function_declaration"
                        | "method_declaration"
                        | "go_statement"
                        | "defer_statement"
                )
            })?;
            Some((name, call, loop_node))
        })
    })
}

fn direct_query<'t>(file: &'t File, function: Node<'t>) -> Option<Node<'t>> {
    let alias = package_alias(file, "database/sql", "sql")?;
    let list = children(function.child_by_field_name("body")?)
        .find(|node| node.kind() == "statement_list")?;
    let query = returned_expression(list).filter(|node| node.kind() == "call_expression")?;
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
