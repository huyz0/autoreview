use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::super::package::{item_declares_nil, package_declares_nil, package_dot_import};
use super::{
    declaration_names, descendants, has_opaque_http_defaults, local_names, location, package_alias,
    parts, remote_cleartext_url, selector, string, text, unparenthesized, File, Rule,
};

const GOREQUEST: &str = "github.com/parnurzeal/gorequest";
const GREQUESTS: &str = "github.com/levigross/grequests";

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-third-party-http-client-cleartext-request",
    category: "security",
    subcategories: &["transport.tls"],
    title: "Go HTTP library sends to a remote plaintext URL",
    message: "Use an HTTPS destination so the client can verify the remote service and protect the request in transit.",
    reference: "https://cwe.mitre.org/data/definitions/319.html",
};

pub(in crate::analyzers::framework_checks::go_cancel) fn findings(
    file: &File,
    peers: &[&File],
) -> Vec<AgentFinding> {
    let source = &file.source;
    if !source.contains("://") {
        return Vec::new();
    }
    let gorequest = package_alias(file, GOREQUEST, "gorequest")
        .filter(|_| !peers.iter().any(|peer| uses_transport_swap(peer)));
    let grequests = package_alias(file, GREQUESTS, "grequests")
        .filter(|_| !peers.iter().any(|peer| has_opaque_http_defaults(peer)));
    if gorequest.is_none() && grequests.is_none() {
        return Vec::new();
    }
    let package_shadows_nil =
        grequests.is_some() && peers.iter().any(|peer| package_declares_nil(peer));
    file.functions()
        .flat_map(|function| {
            let locals = local_names(function, source);
            let declarations = declaration_names(function);
            let unshadowed = |alias: &&str| {
                !locals.contains(*alias)
                    && !declarations
                        .iter()
                        .any(|name| text(*name, source) == *alias)
            };
            let gorequest = gorequest.filter(unshadowed);
            let grequests = grequests.filter(unshadowed);
            let builtin_nil =
                grequests.is_some() && !package_shadows_nil && !item_declares_nil(function, source);
            descendants(function).filter_map(move |call| {
                if call.kind() != "call_expression" || call.has_error() {
                    return None;
                }
                let (send, target) = gorequest
                    .and_then(|alias| gorequest_send(call, alias, source))
                    .or_else(|| {
                        grequests.and_then(|alias| grequests_send(call, alias, source, builtin_nil))
                    })?;
                if !remote_cleartext_url(&string(target, source)?) {
                    return None;
                }
                let mut primary = location(&file.path, send, source);
                primary.snippet = "Go HTTP library send call".into();
                let mut url = location(&file.path, target, source);
                url.snippet = "Remote HTTP URL".into();
                Some(RULE.finding(primary, vec![url]))
            })
        })
        .collect()
}

fn uses_transport_swap(file: &File) -> bool {
    if !file.source.contains("DisableTransportSwap") {
        return false;
    }
    package_dot_import(file, GOREQUEST)
        || package_alias(file, GOREQUEST, "gorequest").is_some_and(|alias| {
            descendants(file.root())
                .any(|node| selector(node, &file.source) == Some((alias, "DisableTransportSwap")))
        })
}

fn gorequest_send<'t>(call: Node<'t>, alias: &str, source: &str) -> Option<(Node<'t>, Node<'t>)> {
    let (mut receiver, terminal, arguments) = method_call(call)?;
    let count = match text(terminal, source) {
        "End" | "EndBytes" => 0,
        "EndStruct" => 1,
        _ => return None,
    };
    if !exact_arguments(arguments, count) {
        return None;
    }
    loop {
        let (previous, step, arguments) = method_call(receiver)?;
        let step = text(step, source);
        if request_verb(step) {
            let (package, constructor, constructor_args) = method_call(previous)?;
            if package.kind() != "identifier"
                || text(package, source) != alias
                || text(constructor, source) != "New"
                || !exact_arguments(constructor_args, 0)
                || !exact_arguments(arguments, 1)
            {
                return None;
            }
            return Some((terminal, unparenthesized(parts(arguments).next()?)?));
        }
        let count = match step {
            "Set" => 2,
            "Timeout" => 1,
            _ => return None,
        };
        if !exact_arguments(arguments, count) {
            return None;
        }
        receiver = previous;
    }
}

fn grequests_send<'t>(
    call: Node<'t>,
    alias: &str,
    source: &str,
    builtin_nil: bool,
) -> Option<(Node<'t>, Node<'t>)> {
    let (package, send, arguments) = method_call(call)?;
    if package.kind() != "identifier" || text(package, source) != alias {
        return None;
    }
    let name = text(send, source);
    let target = match name {
        // The published no-context Request API applies every variadic option.
        // DoRegularRequest uses nil to mean default options.
        "Request" if exact_arguments(arguments, 2) => method_url(arguments, source)?,
        "DoRegularRequest" if builtin_nil && exact_arguments(arguments, 3) => {
            let options = unparenthesized(parts(arguments).nth(2)?)?;
            if options.kind() != "nil" {
                return None;
            }
            method_url(arguments, source)?
        }
        name if request_verb(name) && exact_arguments(arguments, 1) => parts(arguments).next()?,
        _ => return None,
    };
    Some((send, unparenthesized(target)?))
}

fn method_url<'t>(arguments: Node<'t>, source: &str) -> Option<Node<'t>> {
    let mut arguments = parts(arguments);
    let verb = string(unparenthesized(arguments.next()?)?, source)?;
    if !matches!(
        verb.as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) {
        return None;
    }
    arguments.next()
}

fn request_verb(name: &str) -> bool {
    matches!(
        name,
        "Get" | "Head" | "Post" | "Put" | "Patch" | "Delete" | "Options"
    )
}

fn method_call(call: Node<'_>) -> Option<(Node<'_>, Node<'_>, Node<'_>)> {
    let call = unparenthesized(call)?;
    if call.kind() != "call_expression" {
        return None;
    }
    let selector = unparenthesized(call.child_by_field_name("function")?)?;
    if selector.kind() != "selector_expression" {
        return None;
    }
    Some((
        selector.child_by_field_name("operand")?,
        selector.child_by_field_name("field")?,
        call.child_by_field_name("arguments")?,
    ))
}

fn exact_arguments(arguments: Node<'_>, count: usize) -> bool {
    parts(arguments).count() == count
        && parts(arguments).all(|arg| arg.kind() != "variadic_argument")
}

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn go_third_party_http_checks_only_proven_sending_calls() {
        let source = r#"
package curl
import (
    fluent "github.com/parnurzeal/gorequest"
    direct "github.com/levigross/grequests"
)
func review() {
    var result map[string]string
    _, _, _ = fluent.New().
        Get("http://fixture-only-marker:dummy@service.example.test/private?key=fixture-only-marker"). // fluent url
        Set("Accept", "application/json").
        End() // fluent send
    _, _, _ = fluent.New().Post("http://service.example.test/item").Timeout(0).EndStruct(&result) // struct send
    _, _ = direct.Get("http://service.example.test/item") // direct send
    _, _ = direct.Request("POST",
        "http://service.example.test/item", // request url
    ) // request terminator
    _, _ = direct.DoRegularRequest("HEAD", "http://service.example.test/item", nil) // regular send
    _ = fluent.New().Put("http://service.example.test/item")
    _, _ = fluent.New().Get("http://service.example.test/item").MakeRequest()
    _, _, _ = fluent.New().Get("http://service.example.test/item").Proxy("http://proxy.example.test").End()
    _, _, _ = fluent.New().Get("http://service.example.test/replaced").Post("https://service.example.test/item").End()
    _, _, _ = fluent.New().Get("http://127.0.0.1/item").End()
    _, _ = direct.Get("https://service.example.test/item")
    _, _ = direct.Get("http://service.example.test/item", nil)
    _, _ = direct.Get("http://service.example.test/item", direct.UserAgent("example"))
    _, _ = direct.Request("invalid method", "http://service.example.test/item")
    _, _ = (direct).Get("http://service.example.test/item")
    _, _, _ = (fluent).New().Get("http://service.example.test/item").End()
}
func shadowed(direct interface{ Get(string) (int, error) }) {
    _, _ = direct.Get("http://service.example.test/item")
}
"#;
        let directory = tempfile::tempdir().unwrap();
        let cases = [
            (
                "defaults/calls.go",
                Some((
                    "setup.go",
                    r#"
package curl
import standard "net/http"
func configure(client *standard.Client) { standard.DefaultClient = client }
"#,
                )),
                true,
                false,
            ),
            (
                "dot-defaults/calls.go",
                Some((
                    "setup.go",
                    r#"
package curl
import . "net/http"
func configure(client *Client) { DefaultClient = client }
"#,
                )),
                true,
                false,
            ),
            (
                "dot-swap/calls.go",
                Some((
                    "setup.go",
                    r#"
package curl
import . "github.com/parnurzeal/gorequest"
func configure() { DisableTransportSwap = true }
"#,
                )),
                false,
                true,
            ),
            ("normal/calls.go", None, true, true),
            (
                "swap/calls.go",
                Some((
                    "configure.go",
                    r#"
package curl
import request "github.com/parnurzeal/gorequest"
func configure() { request.DisableTransportSwap = true }
"#,
                )),
                false,
                true,
            ),
        ];
        let mut paths = Vec::new();
        for (path, extra, _, _) in cases {
            let absolute = directory.path().join(path);
            let parent = absolute.parent().unwrap();
            std::fs::create_dir_all(parent).unwrap();
            std::fs::write(&absolute, source).unwrap();
            if let Some((name, contents)) = extra {
                std::fs::write(parent.join(name), contents).unwrap();
            }
            paths.push(path.into());
        }
        let line = |marker| {
            source
                .lines()
                .position(|line| line.contains(marker))
                .unwrap() as u32
                + 1
        };
        let matches: Vec<_> = run_framework_checks(directory.path(), &paths)
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .collect();
        let mut actual: Vec<_> = matches
            .iter()
            .map(|finding| {
                let related = finding.related_locations.as_deref().unwrap();
                assert_eq!(related.len(), 1);
                for snippet in [&finding.location.snippet, &related[0].snippet] {
                    assert!(!snippet.contains("fixture-only-marker"));
                    assert!(!snippet.contains("service.example"));
                }
                (
                    finding.location.path.as_str(),
                    finding.location.range.start_line,
                    related[0].range.start_line,
                )
            })
            .collect();
        actual.sort_unstable();
        let fluent = [
            (line("// fluent send"), line("// fluent url")),
            (line("// struct send"), line("// struct send")),
        ];
        let direct = [
            (line("// direct send"), line("// direct send")),
            (line("= direct.Request(\"POST\""), line("// request url")),
            (line("// regular send"), line("// regular send")),
        ];
        let mut expected = Vec::new();
        for (path, _, has_fluent, has_direct) in cases {
            if has_fluent {
                expected.extend(fluent.map(|(send, url)| (path, send, url)));
            }
            if has_direct {
                expected.extend(direct.map(|(send, url)| (path, send, url)));
            }
        }
        expected.sort_unstable();
        assert_eq!(actual, expected);
    }
}
