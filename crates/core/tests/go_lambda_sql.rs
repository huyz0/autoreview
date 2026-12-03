use autoreview_core::run_dataflow_check;
use autoreview_test_support::init_repo;

#[test]
fn checks_registered_event_body_flow_to_standard_database_query_text() {
    let source = r#"package main
import (
    "context"
    store "database/sql"
    "fmt"
    "strconv"
    api "github.com/aws/aws-lambda-go/events"
    entry "github.com/aws/aws-lambda-go/lambda"
)
var (
    db *store.DB
)
type OtherEvent struct { Body string }
type OtherDB struct{}
func (OtherDB) Exec(string) {}

func report(ctx context.Context, event api.APIGatewayProxyRequest) {
    db, _ = store.Open("demo", "")
    input := event.Body
    query := "select " + input
    _, _ = db.Query(query) // finding
    _, _ = db.QueryContext(ctx, "select $1", input)
    safe, _ := strconv.Atoi(input)
    numeric := fmt.Sprintf("select %d", safe)
    _, _ = db.Exec(numeric)

    local, _ := store.Open("demo", "")
    _, _ = local.ExecContext(ctx, query) // finding
    {
        db := OtherDB{}
        db.Exec(query)
    }
}

func v2(ctx context.Context, event *api.APIGatewayV2HTTPRequest) {
    body := event.Body
    _, _ = db.QueryContext(ctx, body) // finding
}
func noRegistration(event api.APIGatewayProxyRequest) {
    body := event.Body
    _, _ = db.Query(body)
}
func overwritten(event api.APIGatewayProxyRequest) {
    event.Body = "fixed"
    value := event.Body
    _, _ = db.Query(value)
}
func custom(event OtherEvent) {
    body := event.Body
    _, _ = db.Query(body)
}
func unrelated(event api.APIGatewayProxyRequest) {
    id := event.RequestContext.RequestID
    _, _ = db.Query(id)
}
func shadowedRegistration(event api.APIGatewayProxyRequest) {
    body := event.Body
    _, _ = db.Query(body)
}
func wrongSignature(event api.APIGatewayProxyRequest, target *store.DB) {
    body := event.Body
    _, _ = target.Query(body)
}
func main() {
    entry.Start(report)
    entry.Start(v2)
    entry.Start(overwritten)
    entry.Start(custom)
    entry.Start(unrelated)
    entry.Start(wrongSignature)
    {
        shadowedRegistration := func() {}
        entry.Start(shadowedRegistration)
    }
}
"#;
    assert_marked_findings(source);
}

#[test]
fn rejects_lambda_and_event_package_lookalikes() {
    for source in [
        r#"package main
import ("database/sql"; "github.com/aws/aws-lambda-go/events"; "example.invalid/lambda")
var db *sql.DB
func handler(e events.APIGatewayProxyRequest) {
    text := e.Body
    db.Exec(text)
}
func main() { lambda.Start(handler) }
"#,
        r#"package main
import ("database/sql"; "example.invalid/events"; "github.com/aws/aws-lambda-go/lambda")
var db *sql.DB
func handler(e events.APIGatewayProxyRequest) {
    text := e.Body
    db.Exec(text)
}
func main() { lambda.Start(handler) }
"#,
    ] {
        assert_marked_findings(source);
    }
}

fn assert_marked_findings(source: &str) {
    let repo = init_repo(&[("lambda.go", source)]);
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("// finding"))
        .map(|(index, _)| index as u32 + 1)
        .collect();
    let mut actual: Vec<_> = run_dataflow_check(repo.path(), &["lambda.go".into()], &[])
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some("go-lambda-body-to-sql-text"))
        .map(|finding| finding.location.range.start_line)
        .collect();
    actual.sort_unstable();
    assert_eq!(actual, expected);
}
