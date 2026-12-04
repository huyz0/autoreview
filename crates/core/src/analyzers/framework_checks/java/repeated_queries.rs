use std::collections::HashMap;
use std::path::Path;

use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Location};
use tree_sitter::Node;

use super::super::repeated_query::{enclosing_loop, finding, incomplete, JAVA};
use super::hierarchy::{Candidate, Lookup, Type};
use super::{
    bindings, children, class_members, containing, descendants, parse_source, parser_for, sql,
    Hierarchy, Java, Language,
};

pub(super) struct Queries<'a> {
    root: &'a Path,
    sites: HashMap<(String, usize), Result<Option<Location>, ()>>,
}

impl<'a> Queries<'a> {
    pub(super) fn new(root: &'a Path) -> Self {
        Self {
            root,
            sites: HashMap::new(),
        }
    }

    pub(super) fn findings(
        &mut self,
        java: &Java<'_>,
        hierarchy: &Hierarchy,
        coverage: &mut Vec<AnalysisCoverageIssue>,
    ) -> Vec<AgentFinding> {
        let mut findings = Vec::new();
        for class in descendants(java.root).filter(|node| node.kind() == "class_declaration") {
            let Some(owner) = hierarchy.owner(java, class) else {
                continue;
            };
            let lookup = Lookup::new(hierarchy, owner);
            for caller in class_members(class).filter(|node| node.kind() == "method_declaration") {
                for (call, loop_node) in loop_calls(caller) {
                    let target = match call.child_by_field_name("object") {
                        Some(receiver) if receiver.kind() != "this" => {
                            static_target(java, hierarchy, owner, receiver, call)
                        }
                        _ => lookup.resolve(java, caller, call, false),
                    };
                    let Some(target) = target else { continue };
                    // Dynamic dispatch can replace an instance helper outside the snapshot.
                    if target.overridable() {
                        continue;
                    }
                    let key = (target.method.location.path.clone(), target.method.start);
                    match self
                        .sites
                        .entry(key)
                        .or_insert_with(|| query_site(self.root, java, hierarchy, target))
                    {
                        Ok(Some(query)) => findings.push(finding(
                            &JAVA,
                            java.location(call),
                            java.location(loop_node),
                            query.clone(),
                        )),
                        Ok(None) => {}
                        Err(()) => coverage.push(incomplete(
                            &JAVA,
                            java.path,
                            call,
                            "Resolved Java helper source could not be read",
                        )),
                    }
                }
            }
        }
        findings
    }
}

fn loop_calls(caller: Node<'_>) -> impl Iterator<Item = (Node<'_>, Node<'_>)> {
    let class_body = containing(caller, "class_body");
    caller
        .child_by_field_name("body")
        .into_iter()
        .flat_map(descendants)
        .filter_map(move |node| {
            if node.kind() != "method_invocation" || containing(node, "class_body") != class_body {
                return None;
            }
            let loop_node = enclosing_loop(
                node,
                &[
                    "for_statement",
                    "enhanced_for_statement",
                    "while_statement",
                    "do_statement",
                ],
                |part| {
                    matches!(
                        part.kind(),
                        "lambda_expression" | "method_declaration" | "constructor_declaration"
                    )
                },
            )?;
            Some((node, loop_node))
        })
}

fn static_target<'a>(
    java: &Java<'_>,
    hierarchy: &'a Hierarchy,
    owner: &'a Type,
    receiver: Node<'_>,
    call: Node<'_>,
) -> Option<Candidate<'a>> {
    // Accept an explicitly imported, unshadowed repository type qualifier.
    let class = java.text(receiver);
    if receiver.kind() != "identifier"
        || !java.imports.contains_key(class)
        || hierarchy.ancestor_can_shadow(owner, class)
        || bindings::visible_declaration(java, receiver, class).is_some()
    {
        return None;
    }
    let name = java.field(call, "name")?;
    Lookup::resolve_static(hierarchy, owner, class, name, sql::arguments(call)?.count())
}

fn query_site(
    root: &Path,
    caller: &Java<'_>,
    hierarchy: &Hierarchy,
    target: Candidate<'_>,
) -> Result<Option<Location>, ()> {
    let method = target.method;
    let path = &method.location.path;
    if path == caller.path {
        return direct_query(caller, hierarchy, method.start);
    }
    let mut parser = parser_for(Language::Java).ok_or(())?;
    let (source, syntax) = parse_source(&mut parser, &root.join(path)).ok_or(())?;
    direct_query(&Java::new(path, &source, &syntax), hierarchy, method.start)
}

fn direct_query(
    java: &Java<'_>,
    hierarchy: &Hierarchy,
    start: usize,
) -> Result<Option<Location>, ()> {
    let method = descendants(java.root)
        .find(|node| node.kind() == "method_declaration" && node.start_byte() == start)
        .ok_or(())?;
    let query = method.child_by_field_name("body").and_then(|body| {
        let mut statements = children(body).filter(|node| !node.is_extra());
        let statement = statements
            .next()
            .filter(|node| node.kind() == "return_statement")?;
        if statements.next().is_some() {
            return None;
        }
        let call = children(statement)
            .find(|node| !node.is_extra())
            .filter(|node| node.kind() == "method_invocation")?;
        let member = java.field(call, "name")?;
        let receiver = call.child_by_field_name("object")?;
        let owners: &[&str] = match member {
            "executeQuery" => &[
                "java.sql.Statement",
                "java.sql.PreparedStatement",
                "java.sql.CallableStatement",
            ],
            "query" | "queryForList" | "queryForObject" => &[
                "org.springframework.jdbc.core.JdbcTemplate",
                "org.springframework.jdbc.core.JdbcOperations",
            ],
            _ => return None,
        };
        sql::receiver_type(java, hierarchy, receiver, owners, &mut Vec::new(), 12)?;
        Some(java.location(call))
    });
    Ok(query)
}
