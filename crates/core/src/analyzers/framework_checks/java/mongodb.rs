use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{bindings, descendants, jdk, sql, Hierarchy, Java};
use crate::analyzers::framework_checks::Rule;

const BASIC: &[&str] = &["com.mongodb.BasicDBObject"];
const BUILDER: &[&str] = &["com.mongodb.BasicDBObjectBuilder"];

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-mongodb-nosqli-where",
    category: "security",
    subcategories: &["injection.nosql"],
    title: "Dynamic JavaScript supplied to MongoDB $where",
    message: "Avoid MongoDB's $where JavaScript operator. Use typed comparison filters such as Filters.eq, or keep the predicate fixed and validate any dynamic input before use.",
    reference: "https://www.mongodb.com/docs/manual/reference/operator/query/where/",
};

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|node| !node.has_error())
        .filter_map(|node| inspect(java, types, node))
        .collect()
}

fn inspect<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    node: Node<'tree>,
) -> Option<AgentFinding> {
    let (key, value) = match node.kind() {
        "method_invocation" => method_sink(java, types, node)?,
        "object_creation_expression" => constructor_sink(java, types, node)?,
        _ => return None,
    };
    if jdk::literal(java, key)? != "$where" || !dynamic_string(java, types, value, 24) {
        return None;
    }
    Some(RULE.finding(java.location(node), Vec::new()))
}

fn method_sink<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let name = java.field(call, "name")?;
    let args: Vec<_> = sql::arguments(call)?.collect();
    let object = call.child_by_field_name("object")?;
    let (owner_names, accepted) = match name {
        "put" => (BASIC, args.len() == 2),
        "append" if args.len() == 2 => {
            if resolved_receiver(java, types, object, BASIC) {
                (BASIC, true)
            } else {
                (BUILDER, true)
            }
        }
        "start" if args.len() == 2 => (BUILDER, true),
        "add" if args.len() == 2 => (BUILDER, true),
        _ => return None,
    };
    if !accepted || !resolved_receiver(java, types, object, owner_names) {
        return None;
    }
    Some((args[0], args[1]))
}

fn constructor_sink<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    creation: Node<'tree>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let typ = creation.child_by_field_name("type")?;
    if !jdk::type_name_is(java, types, typ, "com.mongodb.BasicDBObject") {
        return None;
    }
    let args: Vec<_> = sql::arguments(creation)?.collect();
    match args.as_slice() {
        [key, value] => Some((*key, *value)),
        _ => None,
    }
}

fn resolved_receiver(
    java: &Java<'_>,
    types: &Hierarchy,
    receiver: Node<'_>,
    expected: &'static [&'static str],
) -> bool {
    if expected == BUILDER && jdk::standard_receiver(java, types, receiver, BUILDER[0]) {
        return true;
    }
    let mut evidence = Vec::new();
    if sql::receiver_type(java, types, receiver, expected, &mut evidence, 12).is_some() {
        return true;
    }
    // Chained BasicDBObjectBuilder.start().add/append(...) calls return the
    // builder, so prove the receiver by resolving that immediately preceding
    // factory call rather than accepting any same-named method chain.
    if expected == BUILDER && receiver.kind() == "method_invocation" {
        let factory = receiver;
        return java.field(factory, "name") == Some("start")
            && factory
                .child_by_field_name("object")
                .is_some_and(|owner| jdk::standard_receiver(java, types, owner, BUILDER[0]));
    }
    false
}

fn dynamic_string(java: &Java<'_>, types: &Hierarchy, node: Node<'_>, fuel: u8) -> bool {
    if fuel == 0 {
        return false;
    }
    let node = sql::unwrap(node);
    match node.kind() {
        "string_literal" | "text_block" | "null_literal" => false,
        "identifier" => {
            let Some((binding, ty)) = bindings::visible_value(java, node, java.text(node)) else {
                return false;
            };
            if !jdk::type_name_is(java, types, ty, "java.lang.String") {
                return false;
            }
            if binding
                .parent()
                .is_some_and(|parent| parent.kind() == "formal_parameter")
            {
                return true;
            }
            let Some(initial) = binding.child_by_field_name("value") else {
                return true;
            };
            dynamic_string(java, types, initial, fuel - 1)
        }
        "binary_expression" if java.field(node, "operator") == Some("+") => {
            node.child_by_field_name("left")
                .is_some_and(|part| dynamic_part(java, types, part, fuel - 1))
                || node
                    .child_by_field_name("right")
                    .is_some_and(|part| dynamic_part(java, types, part, fuel - 1))
        }
        "parenthesized_expression" | "cast_expression" => node
            .named_child(0)
            .is_some_and(|part| dynamic_string(java, types, part, fuel - 1)),
        _ => false,
    }
}

fn dynamic_part(java: &Java<'_>, types: &Hierarchy, node: Node<'_>, fuel: u8) -> bool {
    let node = sql::unwrap(node);
    if node.kind() == "identifier" {
        if let Some((binding, ty)) = bindings::visible_value(java, node, java.text(node)) {
            if jdk::type_name_is(java, types, ty, "java.lang.String") {
                return dynamic_string(java, types, node, fuel);
            }
            return binding
                .parent()
                .is_some_and(|parent| parent.kind() == "formal_parameter");
        }
    }
    dynamic_string(java, types, node, fuel)
}

#[cfg(test)]
mod tests {
    #[test]
    fn reports_dynamic_where_construction_and_keeps_controls_quiet() {
        assert!(super::super::super::rules().any(|rule| rule.id == "java-mongodb-nosqli-where"));
        let workspace = tempfile::tempdir().unwrap();
        let positive = include_str!(
            "../../../../tests/fixtures/rules/java-mongodb-nosqli-where/positive.java"
        );
        let negative = include_str!(
            "../../../../tests/fixtures/rules/java-mongodb-nosqli-where/negative.java"
        );
        std::fs::write(workspace.path().join("Positive.java"), positive).unwrap();
        std::fs::write(workspace.path().join("Negative.java"), negative).unwrap();
        let findings = crate::analyzers::framework_checks::run_framework_checks(
            workspace.path(),
            &["Positive.java".into(), "Negative.java".into()],
        );
        let hits: Vec<_> = findings
            .iter()
            .filter(|finding| {
                finding.source.rule_id.as_deref() == Some("java-mongodb-nosqli-where")
            })
            .collect();
        assert_eq!(hits.len(), 6, "unexpected findings: {hits:#?}");
        assert!(hits
            .iter()
            .all(|finding| finding.location.path == "Positive.java"));
    }
}
