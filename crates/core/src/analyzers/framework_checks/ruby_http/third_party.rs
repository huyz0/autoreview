use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{arguments, remote_cleartext_uri};
use crate::analyzers::framework_checks::{
    children, descendants, location,
    ruby_syntax::{
        constant_path, import_applies, imports_library, literal_string, modifies_namespace,
        stable_value,
    },
    text, Rule,
};

pub(super) const REQUEST: Rule = Rule {
    id: "ruby-third-party-http-cleartext-request",
    category: "security",
    subcategories: &["web.insecure-transport"],
    title: "Ruby HTTP client sends a request over cleartext",
    message: "Use an HTTPS destination that supports TLS for this request.",
    reference: "https://cwe.mitre.org/data/definitions/319.html",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let httparty = source.contains("httparty")
        && !modifies_namespace(root, source, "HTTParty")
        && !customizes_requests(
            root,
            source,
            &["HTTParty"],
            &["connection_adapter", "default_options"],
        );
    let restclient = source.contains("rest-client")
        && !modifies_namespace(root, source, "RestClient")
        && !customizes_requests(
            root,
            source,
            &["RestClient"],
            &["add_before_execution_proc"],
        );
    if !httparty && !restclient {
        return Vec::new();
    }
    let mut httparty_imports = Vec::new();
    let mut restclient_imports = Vec::new();
    let mut calls = Vec::new();
    for node in descendants(root).filter(|node| node.kind() == "call") {
        if httparty && imports_library(node, source, "httparty") {
            httparty_imports.push(node);
        } else if restclient && imports_library(node, source, "rest-client") {
            restclient_imports.push(node);
        } else if node.child_by_field_name("receiver").is_some() {
            calls.push(node);
        }
    }
    calls
        .into_iter()
        .filter_map(|call| {
            let receiver = call.child_by_field_name("receiver")?;
            let method = call.child_by_field_name("method")?;
            let name = text(method, source);
            let args = arguments(call);
            let (url, imports) = if constant_path(receiver, &["HTTParty"], source) {
                (httparty_url(name, &args, source)?, &httparty_imports)
            } else if constant_path(receiver, &["RestClient"], source) {
                (restclient_url(name, &args)?, &restclient_imports)
            } else if name == "execute"
                && constant_path(receiver, &["RestClient", "Request"], source)
            {
                (request_url(&args, source)?, &restclient_imports)
            } else {
                return None;
            };
            let import = imports
                .iter()
                .find(|import| import_applies(**import, call))?;
            let value = stable_value(url, call, source);
            if !literal_string(value, source)
                .is_some_and(|value| remote_cleartext_uri(value, false))
            {
                return None;
            }
            let mut evidence = location(path, value, source);
            evidence.snippet = "Literal cleartext URL used by this request".into();
            let mut anchor = location(path, method, source);
            anchor.snippet = source[receiver.start_byte()..method.end_byte()].into();
            Some(REQUEST.finding(anchor, vec![location(path, *import, source), evidence]))
        })
        .collect()
}

fn httparty_url<'tree>(verb: &str, args: &[Node<'tree>], source: &str) -> Option<Node<'tree>> {
    if !matches!(
        verb,
        "get" | "post" | "put" | "patch" | "delete" | "head" | "options"
    ) {
        return None;
    }
    let (url, options) = args.split_first()?;
    let mut names = HashSet::new();
    for option in pairs(options) {
        let (key, _) = named_option(option, source)?;
        if !matches!(
            key,
            "format" | "headers" | "body" | "query" | "timeout" | "open_timeout" | "read_timeout"
        ) || !names.insert(key)
        {
            return None;
        }
    }
    Some(*url)
}

fn restclient_url<'tree>(verb: &str, args: &[Node<'tree>]) -> Option<Node<'tree>> {
    let (url, rest) = args.split_first()?;
    let options = match verb {
        "get" | "delete" | "head" | "options" => rest,
        "post" | "put" | "patch" => {
            if rest.first()?.kind() == "pair" {
                rest
            } else {
                let (payload, options) = rest.split_first()?;
                if matches!(
                    payload.kind(),
                    "splat_argument"
                        | "hash_splat_argument"
                        | "block_argument"
                        | "forward_argument"
                ) {
                    return None;
                }
                options
            }
        }
        _ => return None,
    };
    pairs(options)
        .iter()
        .all(|option| option.kind() == "pair")
        .then_some(*url)
}

fn request_url<'tree>(args: &[Node<'tree>], source: &str) -> Option<Node<'tree>> {
    let mut names = HashSet::new();
    let mut url = None;
    let mut recognized_method = false;
    for option in pairs(args) {
        let (key, value) = named_option(option, source)?;
        if !names.insert(key) {
            return None;
        }
        match key {
            "url" => url = Some(value),
            "method" => {
                recognized_method = value.kind() == "simple_symbol"
                    && matches!(
                        text(value, source),
                        ":get" | ":post" | ":put" | ":patch" | ":delete" | ":head" | ":options"
                    );
            }
            "max_redirects" if value.kind() == "integer" => {}
            "headers" if value.kind() == "hash" => {}
            "payload" if value.kind() == "hash" || value.kind() == "string" => {}
            _ => return None,
        }
    }
    if !recognized_method {
        return None;
    }
    url
}

fn pairs<'tree>(args: &[Node<'tree>]) -> Vec<Node<'tree>> {
    match args {
        [hash] if hash.kind() == "hash" => children(*hash)
            .filter(|option| !option.is_extra())
            .collect(),
        _ => args.to_vec(),
    }
}

fn named_option<'tree, 'source>(
    option: Node<'tree>,
    source: &'source str,
) -> Option<(&'source str, Node<'tree>)> {
    if option.kind() != "pair" {
        return None;
    }
    let key = option.child_by_field_name("key")?;
    let name = match key.kind() {
        "hash_key_symbol" => text(key, source),
        "simple_symbol" => text(key, source).strip_prefix(':')?,
        _ => return None,
    };
    Some((name, option.child_by_field_name("value")?))
}

fn customizes_requests(root: Node<'_>, source: &str, owner: &[&str], methods: &[&str]) -> bool {
    descendants(root).any(|node| {
        node.kind() == "call"
            && node
                .child_by_field_name("receiver")
                .is_some_and(|receiver| constant_path(receiver, owner, source))
            && node
                .child_by_field_name("method")
                .is_some_and(|method| methods.contains(&text(method, source)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoreview_langsupport::{parser_for, Language};

    #[test]
    fn resolves_known_ruby_gem_requests_and_quiets_custom_options() {
        let source = r#"require "httparty"
require "rest-client"
HTTParty.get("http://catalog.example.invalid/data", format: :plain)
url = "http://catalog.example.invalid/data"
HTTParty.post(url, body: {category: "sample"})
RestClient.post "http://catalog.example.invalid/data", {category: "sample"}, {accept: :json}
RestClient::Request.execute(method: :get, url: "http://catalog.example.invalid/data", max_redirects: 0)
RestClient::Request.execute(method: :get, url: "http://catalog.example.invalid/data", **options)
HTTParty.get("http://catalog.example.invalid/data", connection_adapter: adapter)
HTTParty.get("https://catalog.example.invalid/data")
RestClient::Request.execute(url: "http://catalog.example.invalid/data")
"#;
        let tree = parser_for(Language::Ruby)
            .unwrap()
            .parse(source, None)
            .unwrap();
        assert!(!tree.root_node().has_error());
        let hits = inspect("fixture.rb", source, tree.root_node());
        assert_eq!(
            hits.iter()
                .map(|hit| hit.location.range.start_line)
                .collect::<Vec<_>>(),
            [3, 5, 6, 7]
        );
    }
}
