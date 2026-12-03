use autoreview_core::run_dataflow_check;
use autoreview_test_support::init_repo;

#[test]
fn selects_template_source_from_proven_go_request_reads() {
    let source = r#"package sample
import (
    "fmt"
    web "net/http"
    view "html/template"
    text "text/template"
    "net/url"
)
type templateLookalike struct{}
func (templateLookalike) Parse(value string) (templateLookalike, error) {
    return templateLookalike{}, nil
}
func render(w web.ResponseWriter, req *web.Request, tmpl *text.Template) {
    _ = req.ParseForm()
    field := req.Form.Get("search")
    var source = fmt.Sprintf("Search: %s", field)
    _, _ = tmpl.Parse(source) // finding
    _, _ = view.New("page").Parse(source) // finding
    html := view.New("html")
    html, err := html.Parse(source) // finding
    if err == nil {
        _ = html.Execute(w, field)
    }
    {
        html := templateLookalike{}
        _, _ = html.Parse(source)
    }
    fixed, _ := view.New("fixed").Parse("Search: {{.}}")
    _ = fixed.Execute(w, field)
}
func explicitReplacement(w web.ResponseWriter, req *web.Request) {
    req.PostForm = url.Values{"search": {"fixed"}}
    field := req.PostForm.Get("search")
    _, _ = view.New("page").Parse(field)
}
func replaceFormValue(req *web.Request) {
    req.Form.Set("search", "fixed")
    field := req.Form.Get("search")
    _, _ = view.New("page").Parse(field)
}
func aliasFormValues(req *web.Request) {
    form := req.PostForm
    form.Set("search", "fixed")
    field := req.PostForm.Get("search")
    _, _ = view.New("page").Parse(field)
}
func importedNameShadow(req *web.Request, view templateLookalike) {
    field := req.URL.Query().Get("name")
    _, _ = view.Parse(field)
}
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
        .filter(|finding| {
            finding.source.rule_id.as_deref() == Some("go-http-input-to-template-source")
        })
        .map(|finding| finding.location.range.start_line)
        .collect::<Vec<_>>();
    actual.sort_unstable();
    assert_eq!(actual, expected);
}
