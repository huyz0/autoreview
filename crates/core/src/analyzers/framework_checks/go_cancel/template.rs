mod response;

use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{children, descendants, location, text, Rule};
use super::http::request_parameter;
use super::package::{local_names, package_alias, package_declares, File};

pub(in crate::analyzers::framework_checks) use response::RULE as HTML_RESPONSE_RULE;

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-request-data-as-trusted-template-type",
    category: "security",
    subcategories: &["web.xss"],
    title: "Go request data is converted to a trusted template type",
    message: "Pass request data to html/template as an ordinary string so the template can escape it for its output context.",
    reference: "https://pkg.go.dev/html/template#hdr-Typed_Strings",
};

pub(super) fn findings(file: &File) -> Vec<AgentFinding> {
    let template = package_alias(file, "html/template", "template");
    let Some(http) = package_alias(file, "net/http", "http") else {
        return Vec::new();
    };
    let fmt = package_alias(file, "fmt", "fmt");
    let io = package_alias(file, "io", "io");
    let package_byte = package_declares(file, "byte");
    let source = &file.source;
    let mut findings = Vec::new();
    for function in file.functions() {
        let mut locals = local_names(function, source);
        locals.extend(
            descendants(function)
                .filter(|node| {
                    matches!(
                        node.kind(),
                        "type_spec" | "type_alias" | "type_parameter_declaration"
                    )
                })
                .flat_map(|node| {
                    children(node)
                        .filter(|child| child.kind() == "type_identifier")
                        .take(1)
                        .chain(node.child_by_field_name("name"))
                })
                .map(|name| text(name, source)),
        );
        if locals.contains(http) {
            continue;
        }
        let Some(params) = function.child_by_field_name("parameters") else {
            continue;
        };
        let Some(body) = function.child_by_field_name("body") else {
            continue;
        };
        let body_locals = local_names(body, source);
        let addressed = addressed_names(body, source);
        let requests: HashSet<_> = children(params)
            .filter_map(|parameter| request_parameter(parameter, source, http))
            .map(|parameter| text(parameter, source))
            .filter(|name| {
                !body_locals.contains(name)
                    && !addressed.contains(name)
                    && !assigned_in(body, name, source)
            })
            .collect();
        if requests.is_empty() {
            continue;
        }
        let fmt = fmt.filter(|alias| !locals.contains(alias));
        let mut input = Input {
            source,
            fmt,
            raw_html: true,
            requests,
            addressed,
        };
        let packages = response::Packages {
            io: io.filter(|alias| !locals.contains(alias)),
            byte_unshadowed: !package_byte && !locals.contains("byte"),
        };
        findings.extend(response::finding(
            &input, &file.path, params, body, http, packages,
        ));
        let Some(template) = template.filter(|alias| !locals.contains(alias)) else {
            continue;
        };
        input.raw_html = false;
        for call in descendants(body).filter(|node| node.kind() == "call_expression") {
            if std::iter::successors(call.parent(), |parent| parent.parent())
                .take_while(|parent| *parent != body)
                .any(|parent| parent.kind() == "func_literal")
            {
                continue;
            }
            if let Some((argument, kind)) = template_conversion(call, template, source) {
                if let Some(read) = input.origin(argument, 0) {
                    let mut anchor = location(&file.path, call, source);
                    anchor.snippet = format!("{template}.{kind}(…)");
                    let mut finding =
                        RULE.finding(anchor, vec![location(&file.path, read, source)]);
                    if let Some(metadata) = &mut finding.meta {
                        metadata.insert("cwe".into(), serde_json::json!(["CWE-79"]));
                    }
                    findings.push(finding);
                }
            }
        }
    }
    findings
}

fn template_conversion<'tree, 'source>(
    call: Node<'tree>,
    package: &str,
    source: &'source str,
) -> Option<(Node<'tree>, &'source str)> {
    let (receiver, method) = call_selector(call, source)?;
    if text(receiver, source) != package
        || !matches!(
            method,
            "HTML" | "HTMLAttr" | "JS" | "JSStr" | "URL" | "CSS" | "Srcset"
        )
    {
        return None;
    }
    let mut args = children(call.child_by_field_name("arguments")?).filter(|arg| !arg.is_extra());
    let argument = args.next()?;
    args.next().is_none().then_some((argument, method))
}

fn call_selector<'tree, 'source>(
    node: Node<'tree>,
    source: &'source str,
) -> Option<(Node<'tree>, &'source str)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let callee = node.child_by_field_name("function")?;
    selector(callee, source)
}

fn selector<'tree, 'source>(
    node: Node<'tree>,
    source: &'source str,
) -> Option<(Node<'tree>, &'source str)> {
    if node.kind() != "selector_expression" {
        return None;
    }
    Some((
        node.child_by_field_name("operand")?,
        text(node.child_by_field_name("field")?, source),
    ))
}

struct Input<'source> {
    source: &'source str,
    fmt: Option<&'source str>,
    raw_html: bool,
    requests: HashSet<&'source str>,
    addressed: HashSet<&'source str>,
}

impl Input<'_> {
    fn origin<'tree>(&self, node: Node<'tree>, depth: u8) -> Option<Node<'tree>> {
        if depth >= 24 {
            return None;
        }
        match node.kind() {
            "parenthesized_expression" => {
                self.origin(children(node).find(|child| !child.is_extra())?, depth + 1)
            }
            "identifier" => self.previous_evidence(node, depth + 1, Self::origin),
            "binary_expression" if node.child_by_field_name("operator")?.kind() == "+" => {
                children(node)
                    .filter(|child| !child.is_extra())
                    .find_map(|child| self.origin(child, depth + 1))
            }
            "call_expression" => {
                let (receiver, method) = call_selector(node, self.source)?;
                if argument_count(node) == Some(1)
                    && ((matches!(method, "FormValue" | "PostFormValue" | "PathValue")
                        && self.request_origin(receiver, depth + 1).is_some())
                        || (method == "Get" && self.values_origin(receiver, depth + 1).is_some()))
                {
                    return Some(node);
                }
                if self.fmt != Some(text(receiver, self.source))
                    || !matches!(method, "Sprint" | "Sprintf" | "Sprintln")
                {
                    return None;
                }
                let mut args =
                    children(node.child_by_field_name("arguments")?).filter(|arg| !arg.is_extra());
                if self.raw_html && method == "Sprintf" {
                    return response::format_origin(self, args.next()?, args, depth + 1);
                }
                args.find_map(|argument| self.origin(argument, depth + 1))
            }
            "index_expression" => {
                let slice = node.child_by_field_name("operand")?;
                if slice.kind() == "index_expression"
                    && self
                        .values_origin(slice.child_by_field_name("operand")?, depth + 1)
                        .is_some()
                {
                    Some(node)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn request_origin<'tree>(&self, node: Node<'tree>, depth: u8) -> Option<Node<'tree>> {
        if depth >= 24 || node.kind() != "identifier" {
            return None;
        }
        if self.requests.contains(text(node, self.source)) {
            Some(node)
        } else {
            self.previous_evidence(node, depth + 1, Self::request_origin)
        }
    }

    fn values_origin<'tree>(&self, node: Node<'tree>, depth: u8) -> Option<Node<'tree>> {
        if depth >= 24 {
            return None;
        }
        if node.kind() == "identifier" {
            return self.previous_evidence(node, depth + 1, Self::values_origin);
        }
        if let Some((request, "Header" | "Form" | "PostForm")) = selector(node, self.source) {
            return self.request_origin(request, depth + 1);
        }
        let (url, "Query") = call_selector(node, self.source)? else {
            return None;
        };
        let (request, "URL") = selector(url, self.source)? else {
            return None;
        };
        if argument_count(node) != Some(0) {
            return None;
        }
        self.request_origin(request, depth + 1)
    }

    fn previous_evidence<'tree>(
        &self,
        identifier: Node<'tree>,
        depth: u8,
        evidence: impl Fn(&Self, Node<'tree>, u8) -> Option<Node<'tree>>,
    ) -> Option<Node<'tree>> {
        if depth >= 24 {
            return None;
        }
        let name = text(identifier, self.source);
        if self.addressed.contains(name) {
            return None;
        }
        for owner in std::iter::successors(identifier.parent(), |parent| parent.parent()) {
            if matches!(
                owner.kind(),
                "function_declaration" | "method_declaration" | "func_literal"
            ) {
                break;
            }
            if owner
                .child_by_field_name("initializer")
                .is_some_and(|init| assigned_in(init, name, self.source))
            {
                break;
            }
            if owner
                .parent()
                .is_none_or(|parent| parent.kind() != "statement_list")
            {
                continue;
            }
            for previous in std::iter::successors(owner.prev_named_sibling(), |sibling| {
                sibling.prev_named_sibling()
            }) {
                let states = reaching_values(previous, name, self.source)?;
                if let Some(origin) = states
                    .iter()
                    .flatten()
                    .find_map(|value| evidence(self, *value, depth + 1))
                {
                    return Some(origin);
                }
                if !states.contains(&None) {
                    return None;
                }
            }
        }
        None
    }
}

fn argument_count(call: Node<'_>) -> Option<usize> {
    Some(
        children(call.child_by_field_name("arguments")?)
            .filter(|arg| !arg.is_extra())
            .count(),
    )
}

fn written_names(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    node.child_by_field_name("left")
        .into_iter()
        .flat_map(children)
        .filter(|name| name.kind() == "identifier")
}

fn assigned_in(root: Node<'_>, name: &str, source: &str) -> bool {
    descendants(root).any(|node| {
        matches!(
            node.kind(),
            "assignment_statement" | "short_var_declaration"
        ) && written_names(node).any(|target| text(target, source) == name)
    })
}

fn addressed_names<'source>(root: Node<'_>, source: &'source str) -> HashSet<&'source str> {
    descendants(root)
        .filter(|node| {
            node.kind() == "unary_expression"
                && node
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "&")
        })
        .filter_map(|node| node.child_by_field_name("operand"))
        .filter(|target| target.kind() == "identifier")
        .map(|target| text(target, source))
        .collect()
}

// Each entry is an RHS for a continuing branch. None means it retains the
// incoming value. An unknown write prevents a claim about the earlier value.
fn reaching_values<'tree>(
    statement: Node<'tree>,
    name: &str,
    source: &str,
) -> Option<Vec<Option<Node<'tree>>>> {
    if statement.kind() == "return_statement" {
        return Some(Vec::new());
    }
    if matches!(
        statement.kind(),
        "assignment_statement" | "short_var_declaration"
    ) && written_names(statement).any(|target| text(target, source) == name)
    {
        return Some(vec![Some(single_assignment(statement)?)]);
    }
    if descendants(statement).any(|node| {
        matches!(node.kind(), "var_spec" | "const_spec")
            && node
                .children_by_field_name("name", &mut node.walk())
                .any(|target| text(target, source) == name)
    }) {
        return None;
    }
    if !assigned_in(statement, name, source) {
        return Some(vec![None]);
    }
    if statement.kind() != "if_statement" || statement.child_by_field_name("initializer").is_some()
    {
        return None;
    }
    let consequence = statement.child_by_field_name("consequence")?;
    let mut values = Vec::new();
    let arms = [
        Some(consequence),
        statement.child_by_field_name("alternative"),
    ];
    for arm in arms {
        match arm {
            None => values.push(None),
            Some(block) if block.kind() == "block" => {
                let statements = children(block).find(|node| node.kind() == "statement_list");
                let body = statements
                    .into_iter()
                    .flat_map(children)
                    .filter(|node| !node.is_extra());
                let mut value = None;
                let mut continues = true;
                for statement in body {
                    if statement.kind() == "return_statement" {
                        continues = false;
                        break;
                    }
                    if statement.kind() == "assignment_statement"
                        && written_names(statement).any(|target| text(target, source) == name)
                    {
                        value = Some(single_assignment(statement)?);
                    } else if assigned_in(statement, name, source)
                        || matches!(
                            statement.kind(),
                            "goto_statement" | "break_statement" | "continue_statement"
                        )
                    {
                        return None;
                    }
                }
                if continues {
                    values.push(value);
                }
            }
            _ => return None,
        }
    }
    Some(values)
}

fn single_assignment(statement: Node<'_>) -> Option<Node<'_>> {
    if statement.kind() == "assignment_statement"
        && statement.child_by_field_name("operator")?.kind() != "="
    {
        return None;
    }
    let left = statement.child_by_field_name("left")?;
    let right = statement.child_by_field_name("right")?;
    if left.named_child_count() != 1 || right.named_child_count() != 1 {
        return None;
    }
    right.named_child(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_request_and_template_imports_and_follows_direct_string_flow() {
        let source = r#"package report
import (
    stdfmt "fmt"
    trusted "html/template"
    httpstd "net/http"
)
func query(r *httpstd.Request) trusted.HTML {
    label := r.URL.Query().Get("label")
    return trusted.HTML(stdfmt.Sprintf("Label: %s", label))
}
func form(r *httpstd.Request) trusted.HTMLAttr {
    return trusted.HTMLAttr("title=" + r.FormValue("label"))
}
func literal() trusted.HTML {
    return trusted.HTML("fixed")
}
func overwritten(r *httpstd.Request) trusted.JS {
    label := r.URL.Query().Get("label")
    label = "fixed"
    return trusted.JS(label)
}
func anyFormatter(r *httpstd.Request, stdfmt Formatter) trusted.HTML {
    return trusted.HTML(stdfmt.Sprintf("%s", r.FormValue("label")))
}
type Formatter interface { Sprintf(string, ...any) string }
func mixed(r *httpstd.Request, choose bool) trusted.HTML {
    label := r.FormValue("label")
    result := "fixed"
    if choose {
        result = label
    }
    return trusted.HTML(result)
}
func earlyExit(r *httpstd.Request, choose bool) trusted.HTML {
    result := "fixed"
    if choose {
        result = r.FormValue("label")
        return trusted.HTML("fixed")
    }
    return trusted.HTML(result)
}
func addressed(r *httpstd.Request) trusted.HTML {
    label := r.FormValue("label")
    replace(&label)
    return trusted.HTML(label)
}
func replace(label *string) { *label = "fixed" }
func receiverAliases(request *httpstd.Request) trusted.URL {
    current := request
    query := current.URL.Query()
    return trusted.URL(query.Get("next"))
}
"#;
        let temp = tempfile::tempdir().unwrap();
        let path = "report.go".to_owned();
        std::fs::write(temp.path().join(&path), source).unwrap();
        let hits = super::super::run(temp.path(), &[path])
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .map(|finding| {
                (
                    finding.location.range.start_line,
                    finding.related_locations.unwrap()[0].range.start_line,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(hits, [(9, 8), (12, 12), (32, 27), (51, 51)]);
    }
}
