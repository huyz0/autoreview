use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{bindings, descendants, jdk, sql, Hierarchy, Java};
use crate::analyzers::framework_checks::Rule;

const CONTEXT: &[&str] = &[
    "javax.naming.directory.DirContext",
    "javax.naming.directory.InitialDirContext",
    "javax.naming.event.EventDirContext",
    "javax.naming.ldap.LdapContext",
    "javax.naming.ldap.InitialLdapContext",
];
const SEARCH_CONTROLS: &[&str] = &["javax.naming.directory.SearchControls"];

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-jndi-directory-search-constructed-filter",
    category: "security",
    subcategories: &["injection.ldap"],
    title: "JNDI search inserts a string parameter into its LDAP filter",
    message: "Use a fixed LDAP filter expression with a placeholder and supply the value through the separate filter arguments.",
    reference: "https://docs.oracle.com/en/java/javase/25/docs/api/java.naming/javax/naming/directory/DirContext.html",
};

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|node| !node.has_error() && node.kind() == "method_invocation")
        .filter_map(|call| inspect(java, types, call))
        .collect()
}

fn inspect<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    if java.field(call, "name") != Some("search") {
        return None;
    }
    let object = call.child_by_field_name("object")?;
    let args: Vec<_> = sql::arguments(call)?.collect();
    let (filter, controls) = match args.as_slice() {
        [_, filter] => (*filter, None),
        [_, filter, controls] | [_, filter, _, controls] => (*filter, Some(*controls)),
        _ => return None,
    };
    let parameter = filter_parameter(java, types, filter)?;
    let mut evidence = vec![parameter];
    sql::receiver_type(java, types, object, CONTEXT, &mut evidence, 12)?;
    if let Some(controls) = controls {
        if sql::unwrap(controls).kind() != "null_literal" {
            sql::receiver_type(java, types, controls, SEARCH_CONTROLS, &mut evidence, 12)?;
        }
    }
    let mut lines = std::collections::BTreeSet::from([call.start_position().row]);
    let related = evidence
        .into_iter()
        .filter(|node| lines.insert(node.start_position().row))
        .map(|node| java.location(node))
        .collect();
    let mut finding = RULE.finding(java.location(call), related);
    if let Some(metadata) = &mut finding.meta {
        metadata.insert("cwe".into(), serde_json::json!(["CWE-90"]));
    }
    Some(finding)
}

fn filter_parameter<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    filter: Node<'tree>,
) -> Option<Node<'tree>> {
    let (first, end) = concatenation(java, filter)?;
    if jdk::literal(java, end)? != ")" {
        return None;
    }
    let (start, value) = concatenation(java, first)?;
    let name = jdk::literal(java, start)?
        .strip_prefix('(')?
        .strip_suffix('=')?;
    if !ordinary_attribute(name) || value.kind() != "identifier" {
        return None;
    }
    let spelling = java.text(value);
    let (binding, ty) = bindings::visible_value(java, value, spelling)?;
    let parameter = binding
        .parent()
        .filter(|node| node.kind() == "formal_parameter")?;
    let changes = sql::direct_changes(java, value, parameter, spelling)?;
    let last_assignment = changes
        .iter()
        .map(|(_, operation)| *operation)
        .filter(|operation| operation.kind() == "assignment_expression")
        .last();
    let reassigned_to_fixed = last_assignment.is_some_and(|operation| {
        operation
            .child_by_field_name("right")
            .is_some_and(|right| {
                matches!(
                    sql::unwrap(right).kind(),
                    "string_literal" | "text_block" | "null_literal"
                )
            })
    });
    if !jdk::type_name_is(java, types, ty, "java.lang.String")
        || reassigned_to_fixed
    {
        return None;
    }
    Some(parameter)
}

fn concatenation<'tree>(
    java: &Java<'tree>,
    expression: Node<'tree>,
) -> Option<(Node<'tree>, Node<'tree>)> {
    let expression = sql::unwrap(expression);
    if expression.kind() != "binary_expression" || java.field(expression, "operator") != Some("+") {
        return None;
    }
    Some((
        sql::unwrap(expression.child_by_field_name("left")?),
        sql::unwrap(expression.child_by_field_name("right")?),
    ))
}

fn ordinary_attribute(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_the_filter_slot_of_bound_jndi_search_overloads() {
        let workspace = tempfile::tempdir().unwrap();
        let source = r#"import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.Attributes;
import javax.naming.ldap.InitialLdapContext;
import javax.naming.ldap.LdapName;
class Directory {
    void query(DirContext context, String label, SearchControls controls, Attributes attributes) throws Exception {
        context.search("dc=example", "(uid=" + label + ")");
        context.search(new LdapName("dc=example"), "(cn=" + label + ")");
        context.search("dc=example", "(uid=" + label + ")", controls);
        var named = new InitialLdapContext(null, null);
        named.search(new LdapName("dc=example"), "(cn=" + label + ")", new Object[0], controls);
        context.search("dc=example", "(uid={0})", new Object[]{label}, controls);
        context.search("dc=example", attributes);
        context.search("dc=example", "(uid=" + approved(label) + ")", controls);
        label = "fixed";
        context.search("dc=example", "(uid=" + label + ")", controls);
        label = requestValue();
        context.search("dc=example", "(uid=" + label + ")", controls);
    }
    String approved(String label) { return "fixed"; }
    String requestValue() { return "external"; }
}
"#;
        std::fs::write(workspace.path().join("Directory.java"), source).unwrap();
        let hits = super::super::run(workspace.path(), &["Directory.java".into()]);
        let lines: Vec<_> = hits
            .iter()
            .filter(|hit| hit.source.rule_id.as_deref() == Some(RULE.id))
            .map(|hit| hit.location.range.start_line)
            .collect();
        assert_eq!(lines, [8, 9, 10, 12, 19]);
    }
}
