use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{children, descendants, location, text, Rule};
use super::http::qualified;
use super::package::{declaration_names, local_names, package_alias, File};
use super::package_calls::selector;

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-reverse-proxy-director-configured",
    category: "security",
    subcategories: &["network.reverse-proxy"],
    title: "Go reverse proxy configures the legacy Director hook",
    message: "On Go 1.20 or later, prefer Rewrite and set the outbound URL and forwarding headers explicitly.",
    reference: "https://pkg.go.dev/net/http/httputil#ReverseProxy",
};

pub(super) fn findings(file: &File, peers: &[&File]) -> Vec<AgentFinding> {
    if !file.source.contains("Director") {
        return Vec::new();
    }
    let (Some(httputil), Some(http)) = (
        package_alias(file, "net/http/httputil", "httputil"),
        package_alias(file, "net/http", "http"),
    ) else {
        return Vec::new();
    };
    let source = &file.source;
    let package_shadows_nil = peers.iter().any(|peer| package_declares_nil(peer));
    children(file.root())
        .filter(|item| matches!(item.kind(), "function_declaration" | "method_declaration" | "var_declaration"))
        .filter(|item| {
            let names = local_names(*item, source);
            !names.contains(httputil) && !names.contains(http)
                && !declaration_names(*item).iter().any(|name| matches!(text(*name, source), local if local == http || local == httputil))
        })
        .flat_map(|item| {
            let builtin_nil = !package_shadows_nil && !item_declares_nil(item, source);
            descendants(item).filter_map(move |node| {
                if node.has_error() {
                    return None;
                }
                let (anchor, origin) = match node.kind() {
                    "composite_literal" => literal_director(node, httputil, http, source, builtin_nil)?,
                    "assignment_statement" => assigned_director(node, httputil, http, source)?,
                    _ => return None,
                };
                Some(RULE.finding(
                    location(&file.path, anchor, source),
                    vec![location(&file.path, origin, source)],
                ))
            })
        })
        .collect()
}

fn package_declares_nil(file: &File) -> bool {
    children(file.root()).any(|item| match item.kind() {
        "var_declaration" | "const_declaration" | "type_declaration" => declaration_names(item)
            .iter()
            .any(|name| text(*name, &file.source) == "nil"),
        "function_declaration" => item
            .child_by_field_name("name")
            .is_some_and(|name| text(name, &file.source) == "nil"),
        _ => false,
    })
}

fn item_declares_nil(item: Node<'_>, source: &str) -> bool {
    local_names(item, source).contains("nil")
        || declaration_names(item)
            .iter()
            .any(|name| text(*name, source) == "nil")
        || descendants(item)
            .filter(|node| matches!(node.kind(), "short_var_declaration" | "range_clause"))
            .filter_map(|node| node.child_by_field_name("left"))
            .any(|left| parts(left).any(|binding| text(binding, source) == "nil"))
}

fn literal_director<'t>(
    literal: Node<'t>,
    httputil: &str,
    http: &str,
    source: &str,
    builtin_nil: bool,
) -> Option<(Node<'t>, Node<'t>)> {
    let ty = literal.child_by_field_name("type")?;
    if !qualified(ty, source, httputil, "ReverseProxy") {
        return None;
    }
    let body = literal.child_by_field_name("body")?;
    let mut director = None;
    let mut has_rewrite = false;
    for field in parts(body) {
        if field.kind() != "keyed_element" {
            return None;
        }
        let key = expression(field.child_by_field_name("key")?)?;
        match text(key, source) {
            "Rewrite" => {
                if has_rewrite
                    || !builtin_nil
                    || expression(field.child_by_field_name("value")?)?.kind() != "nil"
                {
                    return None;
                }
                has_rewrite = true;
            }
            "Director"
                if director.replace(key).is_some()
                    || !is_director_function(field.child_by_field_name("value")?, http, source) =>
            {
                return None;
            }
            _ => (),
        }
    }
    Some((director?, ty))
}

fn assigned_director<'t>(
    assignment: Node<'t>,
    httputil: &str,
    http: &str,
    source: &str,
) -> Option<(Node<'t>, Node<'t>)> {
    if assignment.parent()?.kind() != "statement_list"
        || assignment.child_by_field_name("operator")?.kind() != "="
    {
        return None;
    }
    let target = only_expression(assignment.child_by_field_name("left")?)?;
    let (receiver, "Director") = selector(target, source)? else {
        return None;
    };
    let value = only_expression(assignment.child_by_field_name("right")?)?;
    if !is_director_function(value, http, source)
        || replaced_before_observation(assignment, receiver, source)
    {
        return None;
    }
    let previous = std::iter::successors(assignment.prev_named_sibling(), |node| {
        node.prev_named_sibling()
    })
    .filter(|node| node.kind() != "comment")
    .find(|node| !snapshots_director(*node, receiver, source))?;
    let (name, call) = short_declaration(previous, source)?;
    if name != receiver || call.kind() != "call_expression" {
        return None;
    }
    let constructor = call.child_by_field_name("function")?;
    if selector(constructor, source) != Some((httputil, "NewSingleHostReverseProxy")) {
        return None;
    }
    let argument = only_expression(call.child_by_field_name("arguments")?)?;
    (argument.kind() != "variadic_argument").then_some((target, constructor))
}

fn is_director_function(value: Node<'_>, http: &str, source: &str) -> bool {
    let check = || {
        let function = expression(value)?;
        if function.kind() != "func_literal" || function.child_by_field_name("result").is_some() {
            return None;
        }
        let parameter = only_expression(function.child_by_field_name("parameters")?)?;
        if parameter.kind() != "parameter_declaration" {
            return None;
        }
        let mut cursor = parameter.walk();
        if parameter
            .children_by_field_name("name", &mut cursor)
            .count()
            > 1
        {
            return None;
        }
        let ty = parameter.child_by_field_name("type")?;
        (ty.kind() == "pointer_type" && qualified(only_expression(ty)?, source, http, "Request"))
            .then_some(())
    };
    check().is_some()
}

fn snapshots_director(node: Node<'_>, receiver: &str, source: &str) -> bool {
    short_declaration(node, source).is_some_and(|(local, value)| {
        local != receiver && selector(value, source) == Some((receiver, "Director"))
    })
}

fn short_declaration<'t, 's>(node: Node<'t>, source: &'s str) -> Option<(&'s str, Node<'t>)> {
    if node.kind() != "short_var_declaration" {
        return None;
    }
    let name = only_expression(node.child_by_field_name("left")?)?;
    let value = only_expression(node.child_by_field_name("right")?)?;
    (name.kind() == "identifier").then_some((text(name, source), value))
}

fn replaced_before_observation(assignment: Node<'_>, receiver: &str, source: &str) -> bool {
    std::iter::successors(assignment.next_named_sibling(), |node| node.next_named_sibling())
        .find(|node| descendants(*node).any(|part| part.kind() == "identifier" && text(part, source) == receiver))
        .filter(|node| node.kind() == "assignment_statement")
        .and_then(|node| node.child_by_field_name("left"))
        .is_some_and(|left| {
            parts(left).any(|place| {
                place.kind() == "identifier" && text(place, source) == receiver
                    || matches!(selector(place, source), Some((name, "Director" | "Rewrite")) if name == receiver)
            })
        })
}

fn expression(mut node: Node<'_>) -> Option<Node<'_>> {
    while matches!(node.kind(), "literal_element" | "parenthesized_expression") {
        node = only_expression(node)?;
    }
    Some(node)
}

fn parts(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    children(node).filter(|part| part.kind() != "comment")
}

fn only_expression(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = parts(node);
    let first = parts.next()?;
    parts.next().is_none().then_some(first)
}

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn go_reverse_proxy_director_requires_bound_ownership_and_an_available_rewrite() {
        let source = r#"
package app
import (
    "net/http"
    util "net/http/httputil"
    "net/url"
)
func literal() *util.ReverseProxy {
    return &util.ReverseProxy{ // literal-origin
        Director: func(req *http.Request) {}, // literal
    }
}
func owned(target *url.URL) *util.ReverseProxy {
    proxy := util.NewSingleHostReverseProxy(target) // constructor-origin
    prior := proxy.Director
    proxy.Director = func(req *http.Request) { prior(req) } // configured
    return proxy
}
func reset(target *url.URL) *util.ReverseProxy {
    proxy := util.NewSingleHostReverseProxy(target)
    proxy.Director = func(req *http.Request) {}
    proxy.Director = nil
    return proxy
}
func escaped(target *url.URL) *util.ReverseProxy {
    proxy := util.NewSingleHostReverseProxy(target)
    use(proxy)
    proxy.Director = func(req *http.Request) {}
    return proxy
}
func declaredParameter(proxy *util.ReverseProxy) {
    proxy.Director = func(req *http.Request) {}
}
func cases() {
    _ = &util.ReverseProxy{Rewrite: func(req *util.ProxyRequest) {}}
    _ = &util.ReverseProxy{Director: nil}
    _ = struct{Director func(*http.Request)}{Director: func(req *http.Request) {}}
    _ = &util.ReverseProxy{Director: func() {}}
    _ = &util.ReverseProxy{Director: func(req *http.Request) {}, Rewrite: nil} // nil-rewrite
}
func shadowedNil() {
    nil := func(req *util.ProxyRequest) {}
    _ = &util.ReverseProxy{Director: func(req *http.Request) {}, Rewrite: nil}
}
"#;
        let directory = tempfile::tempdir().unwrap();
        let paths = ["modern/proxy.go".into(), "old/proxy.go".into()];
        for (path, version) in paths.iter().zip(["1.20", "1.19"]) {
            let file = directory.path().join(path);
            let parent = file.parent().unwrap();
            std::fs::create_dir_all(parent).unwrap();
            std::fs::write(&file, source).unwrap();
            std::fs::write(
                parent.join("go.mod"),
                format!("module example.invalid/proxy\n\ngo {version}\n"),
            )
            .unwrap();
        }
        let findings: Vec<_> = run_framework_checks(directory.path(), &paths)
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .collect();
        let line = |marker| {
            source
                .lines()
                .position(|row| row.ends_with(marker))
                .unwrap() as u32
                + 1
        };
        let expected = [
            (line("// literal"), line("// literal-origin")),
            (line("// configured"), line("// constructor-origin")),
            (line("// nil-rewrite"), line("// nil-rewrite")),
        ];
        assert_eq!(findings.len(), expected.len());
        for (finding, (primary, origin)) in findings.iter().zip(expected) {
            assert_eq!(finding.location.path, "modern/proxy.go");
            assert_eq!(finding.location.range.start_line, primary);
            let evidence = finding.related_locations.as_deref().unwrap();
            assert_eq!(evidence.len(), 1);
            assert_eq!(evidence[0].range.start_line, origin);
        }
    }
}
