use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{descendants, location, text, Rule};
use super::package::{
    declaration_names, local_names, only_named_child, ordinary_children, package_alias,
    package_declares, File,
};
use super::package_calls::{selector, string};

pub(in crate::analyzers::framework_checks) const DIRECTORY_LISTING: Rule = Rule {
    id: "go-http-stock-file-server-directory-listing",
    category: "security",
    subcategories: &["network.service-exposure"],
    title: "Go HTTP route uses a file server that allows directory listing",
    message: "Serve an explicit set of files or reject directory requests before they reach this file handler.",
    reference: "https://pkg.go.dev/net/http#FileServer",
};

pub(in crate::analyzers::framework_checks) const WEBSOCKET_ORIGIN: Rule = Rule {
    id: "go-gorilla-websocket-unconditional-origin",
    category: "security",
    subcategories: &["web.origin-validation"],
    title: "Gorilla WebSocket upgrade accepts every browser origin",
    message:
        "Retain the default same-origin check or limit the upgrade to explicitly trusted origins.",
    reference: "https://pkg.go.dev/github.com/gorilla/websocket#Upgrader",
};

pub(super) fn findings(file: &File, peers: &[&File]) -> Vec<AgentFinding> {
    let http = file
        .source
        .contains("FileServer")
        .then(|| package_alias(file, "net/http", "http"))
        .flatten();
    let websocket = file
        .source
        .contains("CheckOrigin")
        .then(|| package_alias(file, "github.com/gorilla/websocket", "websocket"))
        .flatten()
        .filter(|_| !peers.iter().any(|peer| package_declares(peer, "true")));
    if http.is_none() && websocket.is_none() {
        return Vec::new();
    }
    let source = &file.source;
    file.functions()
        .flat_map(|function| {
            let mut locals: HashSet<_> = local_names(function, source);
            locals.extend(
                declaration_names(function)
                    .into_iter()
                    .map(|node| text(node, source)),
            );
            let http = http.filter(|alias| !locals.contains(alias));
            let websocket =
                websocket.filter(|alias| !locals.contains(alias) && !locals.contains("true"));
            descendants(function).filter_map(move |call| {
                if call.kind() != "call_expression" || call.has_error() {
                    return None;
                }
                let (rule, evidence) = http
                    .and_then(|alias| {
                        file_server(call, alias, source).map(|proof| (&DIRECTORY_LISTING, proof))
                    })
                    .or_else(|| {
                        websocket.and_then(|alias| {
                            permissive_upgrade(call, alias, source)
                                .map(|proof| (&WEBSOCKET_ORIGIN, proof))
                        })
                    })?;
                Some(rule.finding(
                    location(&file.path, call, source),
                    vec![location(&file.path, evidence, source)],
                ))
            })
        })
        .collect()
}

fn file_server<'tree>(call: Node<'tree>, http: &str, source: &str) -> Option<Node<'tree>> {
    let function = call.child_by_field_name("function")?;
    let (owner, method) = selector(function, source)?;
    let arity = match (owner == http, method) {
        (true, "ListenAndServe" | "Handle") => 2,
        (true, "ListenAndServeTLS") => 4,
        (false, "Handle") => {
            let mux = local_origin(function.child_by_field_name("operand")?, call, source)?;
            is_package_call(mux, http, "NewServeMux", source)?;
            if arguments(mux)?.next().is_some() {
                return None;
            }
            2
        }
        _ => return None,
    };
    if arguments(call)?.count() != arity {
        return None;
    }
    let handler = arguments(call)?.next_back()?;
    let handler = local_origin(handler, call, source)?;
    let handler = if is_package_call(handler, http, "StripPrefix", source).is_some() {
        let mut operands = arguments(handler)?;
        string(operands.next()?, source)?;
        let value = operands.next()?;
        if operands.next().is_some() {
            return None;
        }
        local_origin(value, handler, source)?
    } else {
        handler
    };
    is_package_call(handler, http, "FileServer", source)?;
    let directory = only_named_child(handler.child_by_field_name("arguments")?)?;
    is_package_call(directory, http, "Dir", source)?;
    string(
        only_named_child(directory.child_by_field_name("arguments")?)?,
        source,
    )?;
    Some(handler)
}

fn permissive_upgrade<'tree>(
    call: Node<'tree>,
    websocket: &str,
    source: &str,
) -> Option<Node<'tree>> {
    let function = call.child_by_field_name("function")?;
    let (_, "Upgrade") = selector(function, source)? else {
        return None;
    };
    if arguments(call)?.count() != 3 {
        return None;
    }
    let initializer = local_origin(function.child_by_field_name("operand")?, call, source)?;
    let initializer = if initializer.kind() == "unary_expression"
        && initializer.child_by_field_name("operator")?.kind() == "&"
    {
        initializer.child_by_field_name("operand")?
    } else {
        initializer
    };
    if initializer.kind() != "composite_literal" {
        return None;
    }
    let ty = initializer.child_by_field_name("type")?;
    if ty.kind() != "qualified_type"
        || text(ty.child_by_field_name("package")?, source) != websocket
        || text(ty.child_by_field_name("name")?, source) != "Upgrader"
    {
        return None;
    }
    let mut origin =
        ordinary_children(initializer.child_by_field_name("body")?).filter_map(|item| {
            let key = only_named_child(item.child_by_field_name("key")?)?;
            (text(key, source) == "CheckOrigin")
                .then(|| item.child_by_field_name("value"))
                .flatten()
        });
    let callback = only_named_child(origin.next()?)?;
    if origin.next().is_some() || callback.kind() != "func_literal" {
        return None;
    }
    let list = only_named_child(callback.child_by_field_name("body")?)?;
    let statement = only_named_child(list)?;
    if statement.kind() != "return_statement" {
        return None;
    }
    let result = only_named_child(only_named_child(statement)?)?;
    (result.kind() == "true" && text(result, source) == "true").then_some(callback)
}

fn is_package_call(call: Node<'_>, package: &str, method: &str, source: &str) -> Option<()> {
    (call.kind() == "call_expression"
        && selector(call.child_by_field_name("function")?, source)? == (package, method))
        .then_some(())
}

fn arguments(call: Node<'_>) -> Option<impl DoubleEndedIterator<Item = Node<'_>>> {
    Some(
        super::super::children(call.child_by_field_name("arguments")?)
            .filter(|node| !node.is_extra()),
    )
}

fn local_origin<'tree>(
    value: Node<'tree>,
    use_site: Node<'tree>,
    source: &str,
) -> Option<Node<'tree>> {
    let value = if value.kind() == "parenthesized_expression" {
        only_named_child(value)?
    } else {
        value
    };
    if value.kind() != "identifier" {
        return Some(value);
    }
    let name = text(value, source);
    let statement = std::iter::successors(Some(use_site), Node::parent)
        .take_while(|node| node.kind() != "func_literal")
        .find(|node| {
            node.parent()
                .is_some_and(|parent| parent.kind() == "statement_list")
        })?;
    let references = |node: Node<'_>| node.kind() == "identifier" && text(node, source) == name;
    if descendants(statement).any(|part| part != value && references(part)) {
        return None;
    }
    for prior in std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling) {
        if !descendants(prior).any(references) {
            continue;
        }
        if prior.kind() != "short_var_declaration" {
            return None;
        }
        let left = only_named_child(prior.child_by_field_name("left")?)?;
        if !references(left) {
            return None;
        }
        return only_named_child(prior.child_by_field_name("right")?);
    }
    None
}
