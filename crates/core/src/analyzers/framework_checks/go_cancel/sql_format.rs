use std::collections::HashMap;

use autoreview_schema::{AgentFinding, Severity};
use tree_sitter::Node;

use super::package::{declaration_names, local_names, package_alias, File};
use super::package_calls::{selector, string};
use crate::analyzers::framework_checks::{children, descendants, location, text, Rule};

const SQL: &str = "database/sql";
const FMT: &str = "fmt";
const GO_PG: &str = "github.com/go-pg/pg/v10";
const GO_PG_ORM: &str = "github.com/go-pg/pg/v10/orm";
const THIRD_PARTY: [(&str, &str, &str); 7] = [
    ("github.com/jackc/pgx/v4", "pgx", "Conn"),
    ("github.com/jackc/pgx/v5", "pgx", "Conn"),
    ("github.com/jackc/pgx/v4/pgxpool", "pgxpool", "Pool"),
    ("github.com/jackc/pgx/v5/pgxpool", "pgxpool", "Pool"),
    (GO_PG, "pg", "DB"),
    (GO_PG, "pg", "Tx"),
    (GO_PG_ORM, "orm", "Query"),
];

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-sql-formatted-query",
    category: "security",
    subcategories: &["data.sql-injection"],
    title: "Go formats a string parameter into the SQL query text",
    message: "Keep the query text fixed and pass values as bound query arguments. If an identifier must vary, select it from a fixed allowlist.",
    reference: "https://go.dev/doc/database/sql-injection",
};

pub(super) fn findings(file: &File) -> Vec<AgentFinding> {
    let source = &file.source;
    if file.root().has_error() || !source.contains("Sprintf") {
        return Vec::new();
    }
    let Some(fmt) = package_alias(file, FMT, "fmt") else {
        return Vec::new();
    };
    let mut receivers = Vec::new();
    if let Some(alias) = package_alias(file, SQL, "sql") {
        receivers.extend(["DB", "Tx", "Conn"].into_iter().map(|ty| (alias, ty, SQL)));
    }
    for (path, default, ty) in THIRD_PARTY {
        if let Some(alias) = package_alias(file, path, default) {
            receivers.push((alias, ty, path));
        }
    }
    if receivers.is_empty() {
        return Vec::new();
    }

    let mut hits = Vec::new();
    for function in file.functions() {
        let Some(body) = function.child_by_field_name("body") else {
            continue;
        };
        let all_locals = local_names(function, source);
        let mut shadowed = local_names(body, source);
        shadowed.extend(
            declaration_names(body)
                .into_iter()
                .map(|name| text(name, source)),
        );
        shadowed.extend(
            descendants(body)
                .filter(|node| node.kind() == "assignment_statement")
                .filter_map(|node| node.child_by_field_name("left"))
                .flat_map(children)
                .filter(|target| target.kind() == "identifier")
                .map(|target| text(target, source)),
        );
        if all_locals.contains(fmt) || shadowed.contains(fmt) {
            continue;
        }
        let params = parameters(function, source);
        let analysis = QueryScope {
            file,
            fmt,
            receivers: &receivers,
            params,
            shadowed,
            all_locals,
        };
        for call in descendants(body).filter(|node| {
            node.kind() == "call_expression"
                && std::iter::successors(node.parent(), Node::parent)
                    .take_while(|parent| *parent != body)
                    .all(|parent| parent.kind() != "func_literal")
        }) {
            if let Some(hit) = analysis.finding(call) {
                hits.push(hit);
            }
        }
    }
    hits
}

struct QueryScope<'s, 'tree> {
    file: &'s File,
    fmt: &'s str,
    receivers: &'s [(&'s str, &'static str, &'static str)],
    params: HashMap<&'s str, Node<'tree>>,
    shadowed: std::collections::HashSet<&'s str>,
    all_locals: std::collections::HashSet<&'s str>,
}

impl QueryScope<'_, '_> {
    fn finding(&self, call: Node<'_>) -> Option<AgentFinding> {
        let source = &self.file.source;
        let callee = call.child_by_field_name("function")?;
        let (receiver, method) = selector(callee, source)?;
        if self.shadowed.contains(receiver) {
            return None;
        }
        let ty = self.params.get(receiver)?.child_by_field_name("type")?;
        let ty = ty.named_child(0).filter(|_| ty.kind() == "pointer_type")?;
        let alias = text(ty.child_by_field_name("package")?, source);
        let type_name = text(ty.child_by_field_name("name")?, source);
        if self.all_locals.contains(alias) || self.shadowed.contains(alias) {
            return None;
        }
        let (_, _, path) = self
            .receivers
            .iter()
            .find(|(known, ty, _)| *known == alias && *ty == type_name)?;
        let position = query_position(path, type_name, method)?;
        let format_call = args(call)?.nth(position)?;
        if format_call.kind() != "call_expression"
            || selector(format_call.child_by_field_name("function")?, source)
                != Some((self.fmt, "Sprintf"))
        {
            return None;
        }
        let mut format_args = args(format_call)?;
        let literal = format_args.next()?;
        let sql = string(literal, source)?;
        let value = format_args.next()?;
        if format_args.next().is_some()
            || value.kind() != "identifier"
            || !literal_template(&sql, path == &GO_PG_ORM)
        {
            return None;
        }
        let name = text(value, source);
        let input_type = self.params.get(name)?.child_by_field_name("type")?;
        if self.shadowed.contains(name) || text(input_type, source) != "string" {
            return None;
        }
        let mut anchor = location(&self.file.path, callee, source);
        anchor.snippet = "Database method receives a formatted query".into();
        let origin = [
            format_call,
            literal,
            *self.params.get(name)?,
            *self.params.get(receiver)?,
        ];
        let mut related: Vec<_> = origin
            .into_iter()
            .zip([
                "Query text is formatted here [redacted]",
                "SQL format [redacted]",
                "String parameter used in query text",
                "Database receiver type",
            ])
            .map(|(node, label)| {
                let mut evidence = location(&self.file.path, node, source);
                evidence.snippet = label.into();
                evidence
            })
            .collect();
        related.extend(
            descendants(self.file.root())
                .filter(|node| {
                    node.kind() == "import_spec"
                        && node.child_by_field_name("path").is_some_and(|import| {
                            let name = text(import, source).trim_matches(['"', '`']);
                            name == FMT || name == *path
                        })
                })
                .map(|node| location(&self.file.path, node, source)),
        );
        let mut hit = RULE.finding(anchor, related);
        hit.severity = Severity::Medium;
        if let Some(meta) = hit.meta.as_mut() {
            meta.insert("cwe".into(), serde_json::json!(["CWE-89"]));
        }
        Some(hit)
    }
}

pub(super) fn parameters<'s, 'tree>(function: Node<'tree>, source: &'s str) -> HashMap<&'s str, Node<'tree>> {
    let mut names = HashMap::new();
    for parameter in function
        .child_by_field_name("parameters")
        .into_iter()
        .flat_map(children)
    {
        if parameter.kind() != "parameter_declaration" {
            continue;
        }
        let mut cursor = parameter.walk();
        names.extend(
            parameter
                .children_by_field_name("name", &mut cursor)
                .map(|name| (text(name, source), parameter)),
        );
    }
    names
}

fn query_position(path: &str, ty: &str, method: &str) -> Option<usize> {
    if path == GO_PG {
        return match method {
            "Exec" | "ExecOne" => Some(0),
            "ExecContext" | "ExecOneContext" | "Query" | "QueryOne" => Some(1),
            "QueryContext" | "QueryOneContext" => Some(2),
            _ => None,
        };
    }
    if path == GO_PG_ORM {
        return matches!(method, "Where" | "WhereOr").then_some(0);
    }
    match (path == SQL, ty, method) {
        (true, "DB" | "Tx", "Exec" | "Query" | "QueryRow") => Some(0),
        (true, _, "ExecContext" | "QueryContext" | "QueryRowContext")
        | (false, _, "Exec" | "Query" | "QueryRow") => Some(1),
        _ => None,
    }
}

fn args(call: Node<'_>) -> Option<impl Iterator<Item = Node<'_>>> {
    Some(children(call.child_by_field_name("arguments")?).filter(|argument| !argument.is_extra()))
}

fn literal_template(sql: &str, predicate: bool) -> bool {
    if predicate {
        return simple_predicate(sql);
    }
    let Some(keyword) = sql.split_ascii_whitespace().next() else {
        return false;
    };
    if !["SELECT", "UPDATE", "INSERT", "DELETE"]
        .iter()
        .any(|word| keyword.eq_ignore_ascii_case(word))
    {
        return false;
    }
    let mut bytes = sql.bytes();
    let mut marker = false;
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            continue;
        }
        match bytes.next() {
            Some(b'%') => {}
            Some(b's') if !marker => marker = true,
            _ => return false,
        }
    }
    marker
}

fn simple_predicate(sql: &str) -> bool {
    let mut parts = sql.split_ascii_whitespace();
    let Some(column) = parts.next() else {
        return false;
    };
    let plain_column = column.split('.').all(|part| {
        let mut bytes = part.bytes();
        bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    });
    plain_column
        && parts.next().is_some_and(|operator| {
            matches!(operator, "=" | "<>")
                || ["LIKE", "ILIKE"]
                    .iter()
                    .any(|name| operator.eq_ignore_ascii_case(name))
        })
        && parts.next() == Some("'%s'")
        && parts.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn checks_only_dynamic_percent_s_in_the_bound_query_slot() {
        let dir = tempfile::tempdir().unwrap();
        let source = r#"package reader
import (
    "context"
    database "database/sql"
    format "fmt"
    "github.com/jackc/pgx/v5"
)
func read(ctx context.Context, db *database.DB, tx *database.Tx, pg *pgx.Conn, label string, count int) {
    db.Query(format.Sprintf("SELECT label FROM catalog WHERE label='%s'", label))
    tx.ExecContext(ctx, format.Sprintf("UPDATE catalog SET label='%s'", label))
    pg.Query(ctx, format.Sprintf("SELECT label FROM catalog WHERE label='%s'", label))
    db.Query("SELECT label FROM catalog WHERE label = ?", format.Sprintf("%s", label))
    db.Query(format.Sprintf("SELECT label FROM catalog LIMIT %d", count))
}
func changed(db *database.DB, label string) {
    label = "fixed"
    db.Query(format.Sprintf("SELECT label FROM catalog WHERE label='%s'", label))
}
"#;
        std::fs::write(dir.path().join("reader.go"), source).unwrap();
        let hits = run_framework_checks(dir.path(), &["reader.go".to_owned()]);
        assert_eq!(
            hits.iter()
                .filter(|hit| hit.source.rule_id.as_deref() == Some(RULE.id))
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            [9, 10, 11],
        );
    }

    #[test]
    fn uses_go_pg_model_slots_and_keeps_orm_predicates_separate() {
        let dir = tempfile::tempdir().unwrap();
        let source = r#"package reader
import (
    "context"
    "fmt"
    "github.com/go-pg/pg/v10"
    "github.com/go-pg/pg/v10/orm"
)
func read(ctx context.Context, db *pg.DB, tx *pg.Tx, query *orm.Query, label string) {
    db.QueryContext(ctx, nil, fmt.Sprintf("SELECT label FROM catalog WHERE label='%s'", label))
    tx.ExecOne(fmt.Sprintf("UPDATE catalog SET label='%s'", label))
    query.Where(fmt.Sprintf("item.label = '%s'", label))
    query.WhereOr(fmt.Sprintf("item.label ILIKE '%s'", label))
    db.QueryContext(ctx, fmt.Sprintf("SELECT label FROM catalog WHERE label='%s'", label), "SELECT label FROM catalog")
    query.Where("label = ?", fmt.Sprintf("%s", label))
    query.Where(fmt.Sprintf("SELECT label FROM catalog WHERE label='%s'", label))
}
"#;
        std::fs::write(dir.path().join("reader.go"), source).unwrap();
        let hits = run_framework_checks(dir.path(), &["reader.go".to_owned()]);
        assert_eq!(
            hits.iter()
                .filter(|hit| hit.source.rule_id.as_deref() == Some(RULE.id))
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            [9, 10, 11, 12],
        );
    }
}
