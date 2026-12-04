use std::collections::HashMap;
use std::path::Path;

use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Location};
use tree_sitter::Node;

use super::super::repeated_query::{
    enclosing_loop, finding, incomplete, returned_expression, JAVA,
};
use super::hierarchy::{Candidate, Lookup, Type};
use super::{
    bindings, class_members, containing, descendants, parse_source, parser_for, sql, Hierarchy,
    Java, Language,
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
        descendants(java.root)
            .filter(|node| node.kind() == "class_declaration")
            .flat_map(|class| resolved_calls(java, hierarchy, class))
            .filter_map(|(call, loop_node, target)| {
                let key = (target.method.location.path.clone(), target.method.start);
                match self
                    .sites
                    .entry(key)
                    .or_insert_with(|| query_site(self.root, java, hierarchy, target))
                {
                    Ok(Some(query)) => Some(finding(
                        &JAVA,
                        java.location(call),
                        java.location(loop_node),
                        query.clone(),
                    )),
                    Ok(None) => None,
                    Err(()) => {
                        coverage.push(incomplete(
                            &JAVA,
                            java.path,
                            call,
                            "Resolved Java helper source could not be read",
                        ));
                        None
                    }
                }
            })
            .collect()
    }
}

fn resolved_calls<'t, 'index>(
    java: &Java<'t>,
    hierarchy: &'index Hierarchy,
    class: Node<'t>,
) -> Vec<(Node<'t>, Node<'t>, Candidate<'index>)> {
    let Some(owner) = hierarchy.owner(java, class) else {
        return Vec::new();
    };
    let lookup = Lookup::new(hierarchy, owner);
    class_members(class)
        .filter(|node| node.kind() == "method_declaration")
        .flat_map(|caller| {
            loop_calls(caller).map(move |(call, loop_node)| (caller, call, loop_node))
        })
        .filter_map(|(caller, call, loop_node)| {
            let target = match call.child_by_field_name("object") {
                Some(receiver) if receiver.kind() != "this" => {
                    static_target(java, hierarchy, owner, receiver, call)
                }
                _ => lookup.resolve(java, caller, call, false),
            }?;
            // Dynamic dispatch can replace an instance helper outside the snapshot.
            (!target.overridable()).then_some((call, loop_node, target))
        })
        .collect()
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
        let call = returned_expression(body).filter(|node| node.kind() == "method_invocation")?;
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
