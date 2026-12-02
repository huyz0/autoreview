mod text_value;

use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::{bindings, children, descendants, jdk, Hierarchy, Java};
use crate::analyzers::framework_checks::Rule;
pub(super) use text_value::direct_changes;
use text_value::{Content, JavaValue, TextProbe};

pub(in crate::analyzers::framework_checks) const CONSTRUCTED: Rule = Rule {
    id: "java-sql-string-concat",
    category: "security",
    subcategories: &["injection.sql"],
    title: "Java query API receives dynamically constructed text",
    message: "Use fixed SQL or query text and pass values separately through the API's parameter binding. Resolve dynamic identifiers through an allowlist.",
    reference: "https://docs.oracle.com/en/java/javase/25/docs/api/java.sql/java/sql/PreparedStatement.html",
};
pub(in crate::analyzers::framework_checks) const RUNTIME: Rule = Rule {
    id: "java-sql-runtime-text",
    title: "Java query API receives runtime query text",
    message: "Review the callers that supply this query text. Prefer a fixed query and bind values separately. Restrict caller-selected identifiers and query clauses to an allowlist.",
    ..CONSTRUCTED
};

const JDBC: &[&str] = &["java.sql.Statement", "java.sql.Connection"];
const SPRING: &[&str] = &[
    "org.springframework.jdbc.core.JdbcTemplate",
    "org.springframework.jdbc.core.JdbcOperations",
    "org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate",
    "org.springframework.jdbc.core.namedparam.NamedParameterJdbcOperations",
];
const ORM: &[&str] = &[
    "org.hibernate.Session",
    "org.hibernate.StatelessSession",
    "org.hibernate.SharedSessionContract",
    "javax.persistence.EntityManager",
    "jakarta.persistence.EntityManager",
];
const JDO: &[&str] = &["javax.jdo.PersistenceManager", "javax.jdo.Query"];
const VERTX: &[&str] = &[
    "io.vertx.sqlclient.SqlClient",
    "io.vertx.sqlclient.SqlConnection",
    "io.vertx.sqlclient.Pool",
    "io.vertx.pgclient.PgPool",
    "io.vertx.mysqlclient.MySQLPool",
];

pub(super) fn candidate_source(source: &str) -> bool {
    [
        "java.sql",
        "org.springframework.jdbc",
        "org.hibernate",
        ".persistence",
        "javax.jdo",
        "io.vertx",
    ]
    .iter()
    .any(|name| source.contains(name))
}

pub(super) fn findings(java: &Java<'_>, types: &Hierarchy) -> Vec<AgentFinding> {
    descendants(java.root)
        .filter(|node| node.kind() == "method_invocation" && !node.has_error())
        .filter_map(|node| inspect(java, types, node))
        .collect()
}

fn inspect<'t>(java: &Java<'t>, types: &Hierarchy, call: Node<'t>) -> Option<AgentFinding> {
    let member = java.field(call, "name")?;
    let candidates = match member {
        "execute" | "executeQuery" | "executeUpdate" | "executeLargeUpdate" | "addBatch"
        | "prepareStatement" | "prepareCall" => JDBC,
        "query" | "queryForList" | "queryForMap" | "queryForObject" | "queryForRowSet"
        | "queryForStream" | "update" | "batchUpdate" => SPRING,
        "createQuery" | "createNativeQuery" | "createSQLQuery" | "sqlRestriction" => ORM,
        "newQuery" | "newJDOQLQuery" | "newSQLQuery" | "setFilter" | "setGrouping"
        | "setOrdering" => JDO,
        "prepare" | "preparedQuery" => VERTX,
        _ => return None,
    };
    let object = call.child_by_field_name("object")?;
    let mut proof = Vec::new();
    let owner = if member == "sqlRestriction"
        && jdk::standard_receiver(java, types, object, "org.hibernate.criterion.Restrictions")
    {
        "org.hibernate.criterion.Restrictions"
    } else {
        receiver_type(java, types, object, candidates, &mut proof, 12).or_else(|| match member {
            "execute" => receiver_type(java, types, object, SPRING, &mut proof, 12),
            "query" => receiver_type(java, types, object, VERTX, &mut proof, 12),
            _ => None,
        })?
    };
    let args: Vec<_> = arguments(call)?.collect();
    let probe = TextProbe { java, types };
    let slot = operand(owner, member, &args, &probe)?;
    let mut operands = vec![(args[slot], Vec::new())];
    let value = probe.inspect(args[slot], &mut operands[0].1, 28);
    let mut values = vec![value];
    // Only the plain JdbcOperations String... overload accepts SQL text after slot zero.
    if member == "batchUpdate"
        && SPRING[..2].contains(&owner)
        && matches!(values[0], JavaValue::String(_))
    {
        for arg in &args[1..] {
            let mut evidence = Vec::new();
            let value = probe.inspect(*arg, &mut evidence, 28);
            if !matches!(value, JavaValue::String(_)) {
                values.truncate(1);
                operands.truncate(1);
                break;
            }
            values.push(value);
            operands.push((*arg, evidence));
        }
    }
    let (rule, (operand, text_proof)) = values
        .into_iter()
        .zip(operands)
        .filter_map(|(value, operand)| match value {
            JavaValue::String(Content::Constructed) => Some((&CONSTRUCTED, operand)),
            JavaValue::String(Content::Runtime) => Some((&RUNTIME, operand)),
            _ => None,
        })
        .max_by_key(|(rule, _)| rule.id == CONSTRUCTED.id)?;
    proof.extend(text_proof);
    let mut anchor = java.location(call);
    if rule.id == CONSTRUCTED.id {
        anchor.snippet = source_lines(java.source, call).into();
    }
    let mut ranges = Vec::new();
    for site in proof.into_iter().chain(std::iter::once(operand)) {
        if site.start_position().row == call.start_position().row
            || ranges.iter().any(|location: &autoreview_schema::Location| {
                location.range.start_line == site.start_position().row as u32 + 1
            })
        {
            continue;
        }
        let mut evidence = java.location(site);
        evidence.snippet = "Java query text or receiver binding".into();
        ranges.push(evidence);
    }
    let mut finding = rule.finding(anchor, ranges);
    if rule.id == CONSTRUCTED.id {
        finding.severity = Severity::High;
        finding.confidence = 1.0;
    }
    if let Some(meta) = &mut finding.meta {
        meta.insert("cwe".into(), serde_json::json!(["CWE-89"]));
        meta.insert("owasp".into(), serde_json::json!(["A03:2021"]));
    }
    Some(finding)
}

pub(super) fn arguments(node: Node<'_>) -> Option<impl Iterator<Item = Node<'_>>> {
    Some(children(node.child_by_field_name("arguments")?).filter(|node| !node.is_extra()))
}

fn operand<'t>(
    owner: &str,
    method: &str,
    args: &[Node<'t>],
    probe: &TextProbe<'_, 't>,
) -> Option<usize> {
    let arity = args.len();
    if arity == 0 {
        return None;
    }
    match (owner, method) {
        ("java.sql.Statement", "executeQuery" | "addBatch") if arity == 1 => Some(0),
        ("java.sql.Statement", "execute" | "executeUpdate" | "executeLargeUpdate")
            if arity <= 2 =>
        {
            Some(0)
        }
        ("java.sql.Connection", "prepareStatement") if arity <= 4 => Some(0),
        ("java.sql.Connection", "prepareCall") if matches!(arity, 1 | 3 | 4) => Some(0),
        ("javax.jdo.PersistenceManager", "newQuery") => {
            let mut ignored = Vec::new();
            let query_first = matches!(
                probe.inspect(args[0], &mut ignored, 12),
                JavaValue::String(_)
            );
            match arity {
                1 if query_first => Some(0),
                2 if query_first
                    || class_argument(args[0], probe)
                    || typed_argument(args[0], probe, "javax.jdo.Extent") =>
                {
                    Some(1)
                }
                3 if class_argument(args[0], probe) => Some(2),
                _ => None,
            }
        }
        ("javax.jdo.PersistenceManager", "newJDOQLQuery" | "newSQLQuery") if arity == 1 => Some(0),
        ("javax.jdo.Query", "setFilter" | "setGrouping" | "setOrdering") if arity == 1 => Some(0),
        ("org.hibernate.criterion.Restrictions", "sqlRestriction") if matches!(arity, 1 | 3) => {
            Some(0)
        }
        (owner, "createQuery" | "createNativeQuery") if ORM.contains(&owner) && arity <= 2 => {
            Some(0)
        }
        (owner, "createSQLQuery") if owner.starts_with("org.hibernate.") && arity == 1 => Some(0),
        (
            owner,
            "execute" | "query" | "queryForList" | "queryForMap" | "queryForObject"
            | "queryForRowSet" | "queryForStream" | "update" | "batchUpdate",
        ) if SPRING.contains(&owner) => Some(0),
        (owner, "query") if VERTX.contains(&owner) && arity == 1 => Some(0),
        (owner, "preparedQuery") if VERTX.contains(&owner) && arity <= 2 => Some(0),
        ("io.vertx.sqlclient.SqlConnection", "prepare") if arity <= 3 => Some(0),
        _ => None,
    }
}

fn class_argument<'t>(node: Node<'t>, probe: &TextProbe<'_, 't>) -> bool {
    unwrap(node).kind() == "class_literal" || typed_argument(node, probe, "java.lang.Class")
}

fn typed_argument<'t>(node: Node<'t>, probe: &TextProbe<'_, 't>, name: &str) -> bool {
    let node = unwrap(node);
    let typ = match node.kind() {
        "cast_expression" => node.child_by_field_name("type"),
        "identifier" => {
            bindings::visible_value(probe.java, node, probe.java.text(node)).map(|(_, typ)| typ)
        }
        _ => None,
    };
    typ.is_some_and(|typ| jdk::type_name_is(probe.java, probe.types, typ, name))
}

pub(super) fn receiver_type<'t>(
    java: &Java<'t>,
    types: &Hierarchy,
    receiver: Node<'t>,
    names: &'static [&'static str],
    evidence: &mut Vec<Node<'t>>,
    fuel: u8,
) -> Option<&'static str> {
    let fuel = fuel.checked_sub(1)?;
    let receiver = unwrap(receiver);
    let type_node = match receiver.kind() {
        "identifier" => {
            let (binding, type_node) =
                bindings::visible_value(java, receiver, java.text(receiver))?;
            evidence.push(binding);
            if java.text(type_node) == "var" {
                let value = binding.child_by_field_name("value")?;
                // Infer only from a declaration in the same block without a subsequent write.
                let decl = binding.parent()?;
                if text_value::direct_changes(java, receiver, decl, java.text(receiver))?
                    .iter()
                    .any(|(_, part)| part.kind() == "assignment_expression")
                {
                    return None;
                }
                return receiver_type(java, types, value, names, evidence, fuel);
            }
            if names.contains(&"java.sql.Statement")
                && jdk::type_name_is(java, types, type_node, "java.sql.Statement")
                && binding.child_by_field_name("value").is_some_and(|value| {
                    binding
                        .parent()
                        .and_then(|decl| {
                            text_value::direct_changes(java, receiver, decl, java.text(receiver))
                        })
                        .is_some_and(|changes| {
                            !changes
                                .iter()
                                .any(|(_, node)| node.kind() == "assignment_expression")
                        })
                        && receiver_type(
                            java,
                            types,
                            value,
                            &["java.sql.PreparedStatement", "java.sql.CallableStatement"],
                            &mut Vec::new(),
                            fuel,
                        )
                        .is_some()
                })
            {
                return None;
            }
            type_node
        }
        "field_access"
            if receiver
                .child_by_field_name("object")
                .is_some_and(|object| object.kind() == "this") =>
        {
            let (binding, type_node) =
                bindings::declared_field(java, receiver, java.field(receiver, "field")?)?;
            evidence.push(binding);
            type_node
        }
        "cast_expression" | "object_creation_expression" => receiver.child_by_field_name("type")?,
        "method_invocation" => {
            let source = receiver.child_by_field_name("object")?;
            let (parent, product) = match java.field(receiver, "name")? {
                "connection" if arguments(receiver)?.next().is_none() => {
                    // Hibernate 3 exposes its JDBC connection through this API.
                    (&["org.hibernate.Session"][..], "java.sql.Connection")
                }
                "createStatement" => (&["java.sql.Connection"][..], "java.sql.Statement"),
                "prepareStatement" => (&["java.sql.Connection"][..], "java.sql.PreparedStatement"),
                "prepareCall" => (&["java.sql.Connection"][..], "java.sql.CallableStatement"),
                "openSession" => (
                    &["org.hibernate.SessionFactory"][..],
                    "org.hibernate.Session",
                ),
                "createEntityManager" => (
                    &[
                        "javax.persistence.EntityManagerFactory",
                        "jakarta.persistence.EntityManagerFactory",
                    ][..],
                    "",
                ),
                "getPersistenceManager" => (
                    &["javax.jdo.PersistenceManagerFactory"][..],
                    "javax.jdo.PersistenceManager",
                ),
                "newQuery" | "newJDOQLQuery" | "newSQLQuery" => {
                    (&["javax.jdo.PersistenceManager"][..], "javax.jdo.Query")
                }
                _ => return None,
            };
            let bound = receiver_type(java, types, source, parent, evidence, fuel)?;
            let product = if product.is_empty() {
                if bound.starts_with("jakarta") {
                    "jakarta.persistence.EntityManager"
                } else {
                    "javax.persistence.EntityManager"
                }
            } else {
                product
            };
            return names
                .iter()
                .copied()
                .find(|candidate| *candidate == product);
        }
        _ => return None,
    };
    names
        .iter()
        .copied()
        .find(|name| jdk::type_name_is(java, types, type_node, name))
}

pub(super) fn unwrap(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(child) = children(node).find(|node| !node.is_extra()) else {
            break;
        };
        node = child;
    }
    node
}

fn source_lines<'s>(source: &'s str, node: Node<'_>) -> &'s str {
    let start = source[..node.start_byte()]
        .rfind('\n')
        .map_or(0, |offset| offset + 1);
    let end = node.end_byte()
        + source[node.end_byte()..]
            .find('\n')
            .unwrap_or(source.len() - node.end_byte());
    source[start..end].trim_end_matches('\r')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hibernate_legacy_connection_uses_the_jdbc_query_operand() {
        let root = tempfile::tempdir().unwrap();
        let source = r#"import java.sql.PreparedStatement;
import org.hibernate.Session;
import org.hibernate.SessionFactory;
class Report {
    void direct(Session session, String label) throws Exception {
        String query = "SELECT label FROM reports WHERE label = '" + label + "'";
        try (PreparedStatement ps = session.connection().prepareStatement(query)) {
            ps.executeQuery();
        }
    }
    void fromFactory(SessionFactory factory, String label) throws Exception {
        var session = factory.openSession();
        String query = "SELECT label FROM reports WHERE label = '" + label + "'";
        session.connection().prepareStatement(query);
        session.connection().prepareStatement("SELECT label FROM reports WHERE label = ?");
    }
    void unknown(FakeSession session, String label) throws Exception {
        session.connection().prepareStatement("SELECT label FROM reports WHERE label = '" + label + "'");
    }
}
"#;
        std::fs::write(root.path().join("Report.java"), source).unwrap();
        let rows = super::super::run(root.path(), &["Report.java".into()]);
        let lines: Vec<_> = rows
            .iter()
            .filter(|hit| hit.source.rule_id.as_deref() == Some(CONSTRUCTED.id))
            .map(|hit| hit.location.range.start_line)
            .collect();
        assert_eq!(lines, [7, 14]);
    }

    #[test]
    fn bound_sql_analyzer_preserves_the_legacy_rule_fixture_contract() {
        let root = tempfile::tempdir().unwrap();
        let fixtures = [
            (
                "Positive.java",
                include_str!(
                    "../../../../tests/fixtures/rules/java-sql-string-concat/positive.java"
                ),
            ),
            (
                "Negative.java",
                include_str!(
                    "../../../../tests/fixtures/rules/java-sql-string-concat/negative.java"
                ),
            ),
        ];
        for (name, source) in fixtures {
            std::fs::write(root.path().join(name), source).unwrap();
        }
        let paths = ["Positive.java".into(), "Negative.java".into()];
        let hits: Vec<_> = super::super::run(root.path(), &paths)
            .into_iter()
            .filter(|finding| {
                [CONSTRUCTED.id, RUNTIME.id]
                    .contains(&finding.source.rule_id.as_deref().unwrap_or(""))
            })
            .map(|finding| (finding.source.rule_id.unwrap(), finding.location.path))
            .collect();
        assert_eq!(hits, [(CONSTRUCTED.id.into(), "Positive.java".into())]);
    }

    #[test]
    fn sql_analysis_observes_builder_alias_mutations_and_order() {
        let root = tempfile::tempdir().unwrap();
        let source = r#"
import java.sql.Statement;
import java.sql.SQLException;
class QueryText {
    void build(Statement statement, String column) throws SQLException {
        var builder = new StringBuilder("select id from sample");
        var alias = builder;
        builder.append(" order by ").append(column);
        statement.executeQuery(alias.toString());
    }
    void clear(Statement statement, String clause) throws SQLException {
        var builder = new StringBuilder(clause);
        var alias = builder;
        builder.setLength(0);
        alias.append("select id").append(" from sample");
        statement.executeQuery(builder.toString());
    }
}
"#;
        std::fs::write(root.path().join("QueryText.java"), source).unwrap();
        let hits: Vec<_> = super::super::run(root.path(), &["QueryText.java".into()])
            .into_iter()
            .filter_map(|finding| {
                let id = finding.source.rule_id?;
                [CONSTRUCTED.id, RUNTIME.id]
                    .contains(&id.as_str())
                    .then_some((id, finding.location.range.start_line))
            })
            .collect();
        assert_eq!(hits, [(CONSTRUCTED.id.into(), 9)]);
    }
}
