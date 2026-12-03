use autoreview_schema::AgentFinding;
use tree_sitter::Node;

mod client;
pub(super) mod sequelize;
pub(super) mod server;

use super::web::{
    node_calls::{imports_binding, inside_named_expression, string_literal},
    BindingScopes,
};
use super::{descendants, location, text, Rule};
pub(super) use client::{JAVASCRIPT_RULE, TYPESCRIPT_RULE};

const VARIABLE: &str = "NODE_TLS_REJECT_UNAUTHORIZED";

pub(super) const RULE: Rule = Rule {
    id: "node-tls-verification-disabled-by-environment",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Node.js environment disables TLS certificate verification",
    message: "This assignment disables default TLS certificate verification across the Node.js process. Keep verification enabled and configure a trusted CA for private services.",
    reference: "https://nodejs.org/api/cli.html#node_tls_reject_unauthorizedvalue",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let mut findings = client::inspect(path, source, root);
    findings.extend(server::inspect(path, source, root));
    if !source.contains(VARIABLE) || imports_binding(root, "process", source) {
        return findings;
    }

    let scopes = BindingScopes::new(root, source);
    findings.extend(
        descendants(root)
            .filter(|node| node.kind() == "assignment_expression")
            .filter_map(|assignment| {
                let target = assignment.child_by_field_name("left")?;
                let value = assignment.child_by_field_name("right")?;
                let disables_verification = string_literal(value, source) == Some("0")
                    || (value.kind() == "number" && text(value, source) == "0");
                if !accesses(target, VARIABLE, source) || !disables_verification {
                    return None;
                }
                let env = target.child_by_field_name("object")?;
                let process = env.child_by_field_name("object")?;
                if !accesses(env, "env", source)
                    || process.kind() != "identifier"
                    || text(process, source) != "process"
                    || scopes.visible("process", process).is_some()
                    || inside_named_expression(process, "process", source)
                {
                    return None;
                }
                Some(RULE.finding(location(path, assignment, source), Vec::new()))
            }),
    );
    findings
}

fn accesses(node: Node<'_>, name: &str, source: &str) -> bool {
    match node.kind() {
        "member_expression" => node
            .child_by_field_name("property")
            .is_some_and(|property| {
                property.kind() == "property_identifier" && text(property, source) == name
            }),
        "subscript_expression" => node
            .child_by_field_name("index")
            .is_some_and(|index| string_literal(index, source) == Some(name)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn detects_the_pinned_numeric_assignment_and_retains_exact_string_semantics() {
        let source = r#"process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = 0;
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '00';
process.env.NODE_TLS_REJECT_UNAUTHORIZED = false;
function shadowed(process) {
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = 0;
}
"#;
        let tree = parser_for(Language::JavaScript)
            .unwrap()
            .parse(source, None)
            .unwrap();
        let hits = inspect("tls.js", source, tree.root_node());
        assert_eq!(
            hits.iter()
                .filter(|hit| hit.source.rule_id.as_deref() == Some(RULE.id))
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            [1, 2],
        );
    }
}
