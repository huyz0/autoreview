use std::path::Path;
use std::process::Command;

use autoreview_core::analyzers::framework_checks::{
    review_with_cross_file_smells, FrameworkReview,
};

fn write(root: &Path, path: &str, content: &str) {
    let path = root.join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn hits<'a>(
    review: &'a FrameworkReview,
    rule: &'a str,
) -> impl Iterator<Item = &'a autoreview_schema::AgentFinding> {
    review
        .findings
        .iter()
        .filter(move |finding| finding.source.rule_id.as_deref() == Some(rule))
}

#[test]
fn package_private_checks_keep_cross_file_references_and_report_incomplete_sources() {
    let root = tempfile::tempdir().unwrap();
    let path = "helpers.go";
    write(root.path(), path, "package app\nfunc init() {}\nfunc Public() {}\nfunc handler() {}\nfunc orphan() { orphan() }\ntype unusedType struct{}\ntype usedType struct{}\n");
    write(
        root.path(),
        "use.go",
        "package app\nvar hook = handler\nvar value usedType\n",
    );
    let review = review_with_cross_file_smells(root.path(), &[path.into()], &Default::default());
    let findings: Vec<_> = hits(&review, "go-unreferenced-package-declaration").collect();
    assert_eq!(findings.len(), 2, "{findings:#?}");
    assert!(findings
        .iter()
        .any(|finding| finding.title.ends_with("(orphan)")));
    assert!(findings
        .iter()
        .any(|finding| finding.title.ends_with("(unusedType)")));

    write(root.path(), "unreadable.go", "package app\nfunc {");
    let review = review_with_cross_file_smells(root.path(), &[path.into()], &Default::default());
    assert_eq!(
        hits(&review, "go-unreferenced-package-declaration").count(),
        0
    );
    assert!(review
        .coverage
        .iter()
        .any(|issue| issue.reason == "package_references_incomplete"));
}

#[test]
fn lexical_unused_checks_handle_java_hooks_and_typescript_exports() {
    let root = tempfile::tempdir().unwrap();
    write(
        root.path(),
        "Owner.java",
        r#"
class Owner {
    private void orphan() { orphan(); }
    private class DeadType {}
    private class KeptType {}
    private void used() {}
    @Deprecated private void hook() {}
    private Object readResolve() { return this; }
    public Runnable register() { KeptType value = new KeptType(); return this::used; }
}
"#,
    );
    write(
        root.path(),
        "Reflective.java",
        r#"
class Reflective {
    private void runtimeHook() {}
    public void bind(String name) throws Exception { getClass().getDeclaredMethod(name); }
}
"#,
    );
    write(
        root.path(),
        "module.ts",
        r#"
export const entry = 0;
function orphan() { orphan(); }
type Dead = string;
function used() {}
export { used as callback };
export type Public = string;
interface Payload { token: string }
export function reads(input: Payload) { return input.token; }
"#,
    );
    write(root.path(), "global.ts", "function frameworkHook() {}\n");
    let paths = ["Owner.java", "Reflective.java", "module.ts", "global.ts"].map(str::to_owned);
    let review = review_with_cross_file_smells(root.path(), &paths, &Default::default());
    let methods: Vec<_> = hits(&review, "unused-private-method").collect();
    assert_eq!(methods.len(), 1, "{methods:#?}");
    assert!(methods[0].title.ends_with("(orphan)"));
    let types: Vec<_> = hits(&review, "java-unreferenced-private-type").collect();
    assert_eq!(types.len(), 1, "{types:#?}");
    assert!(types[0].title.ends_with("(DeadType)"));
    let ts: Vec<_> = hits(&review, "typescript-unreferenced-module-declaration").collect();
    assert_eq!(ts.len(), 2, "{ts:#?}");
    assert!(ts
        .iter()
        .all(|finding| finding.location.path == "module.ts"));
    assert!(review.coverage.iter().any(|issue| {
        issue.path.as_deref() == Some("Reflective.java")
            && issue.reason == "declaration_references_unresolved"
    }));
}

#[test]
fn query_helpers_link_call_loop_and_query_in_three_languages() {
    let root = tempfile::tempdir().unwrap();
    write(
        root.path(),
        "loops.go",
        include_str!("fixtures/cross_file_smells/loops.go"),
    );
    write(
        root.path(),
        "queries.go",
        include_str!("fixtures/cross_file_smells/queries.go"),
    );
    write_java_query_fixture(root.path());
    write_typescript_query_fixture(root.path());
    let paths = ["loops.go", "app/Runner.java", "loops.ts"].map(str::to_owned);
    let review = review_with_cross_file_smells(root.path(), &paths, &Default::default());
    for (rule, caller, target) in [
        ("go-query-in-loop-through-helper", "loops.go", "queries.go"),
        (
            "java-query-in-loop-through-helper",
            "app/Runner.java",
            "db/Queries.java",
        ),
        (
            "typescript-query-in-loop-through-helper",
            "loops.ts",
            "queries.ts",
        ),
    ] {
        let findings: Vec<_> = hits(&review, rule).collect();
        assert_eq!(
            findings.len(),
            1,
            "{rule}: {findings:#?}; coverage: {:#?}",
            review.coverage
        );
        let finding = findings[0];
        assert_eq!(finding.location.path, caller);
        let evidence = finding.related_locations.as_ref().unwrap();
        assert_eq!(evidence[0].path, caller);
        assert_eq!(evidence[1].path, target);
    }

    write(
        root.path(),
        "queries.tsx",
        "export function fetchRow() {}\n",
    );
    let review =
        review_with_cross_file_smells(root.path(), &["loops.ts".into()], &Default::default());
    assert_eq!(
        hits(&review, "typescript-query-in-loop-through-helper").count(),
        0
    );
    assert!(review
        .coverage
        .iter()
        .any(|issue| issue.reason == "query_helper_unresolved"));
}

fn write_java_query_fixture(root: &Path) {
    write(
        root,
        "app/Runner.java",
        r#"
package app;
import db.Queries;
import java.sql.PreparedStatement;
public class Runner {
    public void read(PreparedStatement stmt, int[] ids) throws Exception {
        for (int id : ids) { Queries.fetch(stmt).close(); }
        Queries.fetch(stmt).close();
    }
}
"#,
    );
    write(
        root,
        "db/Queries.java",
        r#"
package db;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
public class Queries {
    public static ResultSet fetch(PreparedStatement stmt) throws Exception { return stmt.executeQuery(); }
}
"#,
    );
}

fn write_typescript_query_fixture(root: &Path) {
    write(
        root,
        "loops.ts",
        r#"
import { fetchRow as fetch } from "./queries";
import type { Pool } from "pg";
export async function each(client: Pool, ids: number[]) {
    for (const id of ids) { await fetch(client, id); }
    await fetch(client, 42);
}
export async function shadowed(client: Pool, fetch: (id: number) => Promise<void>, ids: number[]) {
    for (const id of ids) { await fetch(id); }
}
"#,
    );
    write(
        root,
        "queries.ts",
        r#"
import type { Pool as Db } from "pg";
export function fetchRow(client: Db, id: number) {
    return client.query("select name from users where id = $1", [id]);
}
"#,
    );
}

#[test]
fn go_query_fixture_measures_the_query_count_difference() {
    if !Command::new("go")
        .arg("version")
        .output()
        .is_ok_and(|output| output.status.success())
    {
        return;
    }
    let result = Command::new("go")
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cross_file_smells"))
        .args(["test", "loops.go", "queries.go", "query_counts_test.go"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}
