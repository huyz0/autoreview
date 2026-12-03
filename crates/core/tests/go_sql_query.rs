use autoreview_core::run_dataflow_check;
use autoreview_test_support::init_repo;

#[test]
fn selects_go_query_text_from_proven_request_reads() {
    let source = r#"package sample
import (
    "database/sql"
    "fmt"
    web "net/http"
    number "strconv"
    "strings"
)
func parameter(r *web.Request) string {
    return r.URL.Query().Get("id")
}
func build(r *web.Request) string {
    var builder strings.Builder
    id := r.URL.Query().Get("id")
    builder.WriteString("select ")
    builder.WriteString(id)
    return builder.String()
}
func wrap(db *sql.DB, r *web.Request) {
    id := parameter(r)
    q := fmt.Sprintf("select %s", id)
    db.QueryContext(r.Context(), q) // finding
    db.QueryContext(r.Context(), "select $1", id)
    var declared string = fmt.Sprintf("select %s", id)
    db.Exec(declared) // finding
    query := build(r)
    db.Exec(query) // finding
}
func transaction(tx *sql.Tx, r *web.Request) {
    id := r.URL.Query().Get("id")
    tx.ExecContext(r.Context(), id) // finding
}
func handler(db *sql.DB) web.HandlerFunc {
    return func(w web.ResponseWriter, r *web.Request) {
        id := r.URL.Query().Get("id")
        q := "select "
        q += id
        q += " as example"
        _, err := db.Exec(q) // finding
        _ = err
        db.Exec("select $1", id)
        n, _ := number.Atoi(id)
        fixed := fmt.Sprintf("select %d", n)
        db.Exec(fixed)
        var builder strings.Builder
        builder.WriteString("select ")
        builder.WriteString(id)
        query := builder.String()
        db.Exec(query) // finding
        builder.Reset()
        builder.WriteString("select 1")
        fixed = builder.String()
        db.Exec(fixed)
    }
}
type localRequest struct { URL *urlLike }
type urlLike struct{}
func (*urlLike) Query() *urlLike { return nil }
func (*urlLike) Get(string) string { return "fixed" }
func local(db *sql.DB, r *localRequest) {
    id := r.URL.Query().Get("id")
    db.Exec(id)
}
type localDB struct{}
func (localDB) Exec(string) {}
func noQueryText(r *web.Request, local localDB, prepared *sql.Stmt) {
    id := r.URL.Query().Get("id")
    local.Exec(id)
    prepared.Exec(id)
}
func replaced(db *sql.DB, r *web.Request, fixed *web.Request) {
    r = fixed
    id := r.URL.Query().Get("id")
    db.Exec(id)
}
func shadowed(db *sql.DB, r *web.Request, fixed *localRequest) {
    {
        r := fixed
        id := r.URL.Query().Get("id")
        db.Exec(id)
    }
}
func aliasedParser(db *sql.DB, r *web.Request, number customParser) {
    id := r.URL.Query().Get("id")
    value, _ := number.Atoi(id)
    db.Exec(value) // finding
}
type customParser struct{}
func (customParser) Atoi(value string) (string, error) { return value, nil }
"#;
    let path = "main.go";
    let repo = init_repo(&[(path, source)]);
    let expected = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("// finding"))
        .map(|(index, _)| index as u32 + 1)
        .collect::<Vec<_>>();
    let mut actual = run_dataflow_check(repo.path(), &[path.into()], &[])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some("go-http-query-to-sql-text"))
        .map(|finding| finding.location.range.start_line)
        .collect::<Vec<_>>();
    actual.sort_unstable();
    assert_eq!(actual, expected);
}
