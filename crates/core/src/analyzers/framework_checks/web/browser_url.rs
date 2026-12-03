use std::collections::HashSet;

use tree_sitter::Node;

use super::ambient::Ambient;
use super::node_calls::{string_literal, unparenthesized, BindingWrites, NodeCalls};
use super::string_flow::meaningful_children;
use super::{first_argument, string_flow};
use crate::analyzers::framework_checks::{descendants, text};

pub(in crate::analyzers::framework_checks) struct BrowserUrl<'a, 'tree, 'source> {
    calls: &'a NodeCalls<'tree, 'source>,
    source: &'source str,
    writes: &'a BindingWrites<'source>,
    ambient: &'a Ambient<'a, 'tree, 'source>,
    query_writes: HashSet<usize>,
    file_initializers: Option<Node<'tree>>,
}

impl<'a, 'tree, 'source> BrowserUrl<'a, 'tree, 'source> {
    pub fn new(
        root: Node<'tree>,
        calls: &'a NodeCalls<'tree, 'source>,
        source: &'source str,
        writes: &'a BindingWrites<'source>,
        ambient: &'a Ambient<'a, 'tree, 'source>,
    ) -> Self {
        let mut this = Self {
            calls,
            source,
            writes,
            ambient,
            query_writes: HashSet::new(),
            file_initializers: None,
        };
        let mut query_writes = HashSet::new();
        for call in descendants(root).filter(|node| node.kind() == "call_expression") {
            let Some((mut receiver, "set" | "delete" | "append")) = call
                .child_by_field_name("function")
                .and_then(|method| this.member(method))
            else {
                continue;
            };
            for _ in 0..12 {
                if let Some((url, "searchParams")) = this.member(receiver) {
                    receiver = url;
                    continue;
                }
                let Some(binding) = calls.unique_reference_binding(receiver) else {
                    break;
                };
                query_writes.insert(binding.id());
                let Some(initializer) = calls.stable_initializer(receiver, writes) else {
                    break;
                };
                receiver = initializer;
            }
        }
        this.query_writes = query_writes;
        this
    }

    pub fn origin(&self, expression: Node<'tree>, fuel: usize) -> Option<Node<'tree>> {
        string_flow::origin_with_initializer(
            expression,
            fuel,
            &|node| self.initializer(node),
            &|node, remaining| self.source_expression(node, remaining),
        )
    }

    pub fn with_file_initializers(mut self, root: Node<'tree>) -> Self {
        self.file_initializers = Some(root);
        self
    }

    fn initializer(&self, value: Node<'tree>) -> Option<Node<'tree>> {
        self.calls
            .stable_initializer(value, self.writes)
            .or_else(|| {
                let root = self.file_initializers?;
                let initializer = self.calls.file_initializer(value, self.writes)?;
                let name = text(unparenthesized(value)?, self.source);
                (self.ambient.property_intact(name)
                    && !self.ambient.reflected_property_changed(root, name))
                .then_some(initializer)
            })
    }

    pub fn query_value(
        &self,
        value: Node<'tree>,
        fixes_prefix: impl Fn(&str) -> bool,
    ) -> Option<Node<'tree>> {
        self.query_value_from(value, fixes_prefix, |_| false)
    }

    pub fn fixed_text_prefix(&self, value: Node<'tree>) -> String {
        let mut prefix = String::new();
        append_prefix(
            value,
            self.source,
            &|node| self.initializer(node),
            &mut prefix,
            &mut 24,
        );
        prefix
    }

    pub fn query_value_from(
        &self,
        value: Node<'tree>,
        fixes_prefix: impl Fn(&str) -> bool,
        known_parameter: impl Fn(Node<'tree>) -> bool,
    ) -> Option<Node<'tree>> {
        query_value(
            value,
            self.source,
            self,
            &|value| self.initializer(value),
            &fixes_prefix,
            &known_parameter,
            16,
        )
    }

    pub fn location_member(&self, value: Node<'tree>) -> Option<&'source str> {
        let (mut receiver, member) = self.member(value)?;
        for _ in 0..12 {
            if self.global(receiver, "location") {
                return Some(member);
            }
            let binding = self.calls.unique_reference_binding(receiver)?;
            if self
                .writes
                .member_changed(binding, |name| name == member && member != "href")
            {
                return None;
            }
            receiver = self.calls.stable_initializer(receiver, self.writes)?;
        }
        None
    }

    // Raw location.search, hash and href have browser-provided structure.
    // A query lookup can instead yield an arbitrary complete string.
    fn query_lookup(&self, node: Node<'tree>, fuel: usize) -> Option<Node<'tree>> {
        let mut args = string_flow::meaningful_children(node.child_by_field_name("arguments")?);
        if args.next()?.kind() == "spread_element" || args.next().is_some() {
            return None;
        }
        let (receiver, "get") = self.member(node.child_by_field_name("function")?)? else {
            return None;
        };
        self.query_source(receiver, fuel).map(|_| node)
    }

    fn source_expression(&self, node: Node<'tree>, fuel: usize) -> Option<Node<'tree>> {
        if node.kind() == "ternary_expression" {
            return ["consequence", "alternative"]
                .into_iter()
                .filter_map(|field| node.child_by_field_name(field))
                .find_map(|branch| self.origin(branch, fuel));
        }
        if let Some((receiver, field)) = self.member(node) {
            if matches!(field, "search" | "hash" | "href") {
                if self.stable_global(receiver, "location") {
                    return Some(node);
                }
                if let Some(url) = self.resolve_object(receiver, &["search", "hash", "href"]) {
                    if url.kind() == "new_expression"
                        && self.global(url.child_by_field_name("constructor")?, "URL")
                    {
                        return self.origin(first_argument(url)?, fuel);
                    }
                }
            }
        }
        let target = unparenthesized(node.child_by_field_name("function")?)?;
        if ["decodeURI", "decodeURIComponent", "String"]
            .into_iter()
            .any(|name| self.global(target, name))
        {
            return self.origin(first_argument(node)?, fuel);
        }
        let (receiver, method) = self.member(target)?;
        match method {
            "get" => self.query_source(receiver, fuel),
            "slice" | "substring" | "substr" | "trim" | "trimStart" | "trimEnd" => {
                self.origin(receiver, fuel)
            }
            _ => None,
        }
    }

    fn query_source(&self, receiver: Node<'tree>, fuel: usize) -> Option<Node<'tree>> {
        let query = self.resolve_object(receiver, &["get", "set", "append", "delete"])?;
        if query.kind() == "new_expression"
            && self.global(query.child_by_field_name("constructor")?, "URLSearchParams")
        {
            return self.origin(first_argument(query)?, fuel);
        }
        let (url, "searchParams") = self.member(query)? else {
            return None;
        };
        let url = self.resolve_object(url, &["searchParams", "href", "search"])?;
        if url.kind() != "new_expression"
            || !self.global(url.child_by_field_name("constructor")?, "URL")
        {
            return None;
        }
        self.origin(first_argument(url)?, fuel)
    }

    fn resolve_object(&self, mut node: Node<'tree>, relevant: &[&str]) -> Option<Node<'tree>> {
        for _ in 0..12 {
            node = unparenthesized(node)?;
            if node.kind() != "identifier" {
                return Some(node);
            }
            let binding = self.calls.unique_reference_binding(node)?;
            if self.query_writes.contains(&binding.id())
                || self
                    .writes
                    .member_changed(binding, |name| relevant.contains(&name))
            {
                return None;
            }
            node = self.initializer(node)?;
        }
        None
    }

    fn stable_global(&self, mut node: Node<'tree>, expected: &str) -> bool {
        for _ in 0..12 {
            if self.global(node, expected) {
                return true;
            }
            let Some(initializer) = self.calls.stable_initializer(node, self.writes) else {
                return false;
            };
            node = initializer;
        }
        false
    }

    fn global(&self, node: Node<'tree>, expected: &str) -> bool {
        let Some(node) = unparenthesized(node) else {
            return false;
        };
        self.ambient.name(node) == Some(expected)
            || (expected == "location"
                && self.member(node).is_some_and(|(owner, member)| {
                    member == expected && self.ambient.name(owner) == Some("document")
                }))
    }

    fn member(&self, node: Node<'tree>) -> Option<(Node<'tree>, &'source str)> {
        let node = unparenthesized(node)?;
        match node.kind() {
            "member_expression" => self.calls.member(node),
            "subscript_expression" => Some((
                node.child_by_field_name("object")?,
                string_literal(node.child_by_field_name("index")?, self.source)?,
            )),
            _ => None,
        }
    }
}

fn query_value<'t>(
    value: Node<'t>,
    source: &str,
    browser: &BrowserUrl<'_, 't, '_>,
    initialize: &impl Fn(Node<'t>) -> Option<Node<'t>>,
    fixes_prefix: &impl Fn(&str) -> bool,
    known_parameter: &impl Fn(Node<'t>) -> bool,
    fuel: usize,
) -> Option<Node<'t>> {
    let fuel = fuel.checked_sub(1)?;
    let value = unparenthesized(value)?;
    let trace = |part| {
        query_value(
            part,
            source,
            browser,
            initialize,
            fixes_prefix,
            known_parameter,
            fuel,
        )
    };
    match value.kind() {
        "identifier" if known_parameter(value) => Some(value),
        "identifier" => trace(initialize(value)?),
        "call_expression" => browser.query_lookup(value, fuel),
        "template_substitution" => trace(meaningful_children(value).next()?),
        "template_string" | "binary_expression" => {
            let mut prefix = String::new();
            append_prefix(value, source, initialize, &mut prefix, &mut 24);
            if fixes_prefix(&prefix) {
                return None;
            }
            if value.kind() == "template_string" {
                meaningful_children(value)
                    .filter(|part| part.kind() == "template_substitution")
                    .find_map(trace)
            } else if value.child_by_field_name("operator")?.kind() == "+" {
                trace(value.child_by_field_name("left")?)
                    .or_else(|| trace(value.child_by_field_name("right")?))
            } else {
                None
            }
        }
        "ternary_expression" => {
            let condition = unparenthesized(value.child_by_field_name("condition")?)?;
            let branches: &[&str] = match condition.kind() {
                "true" => &["consequence"],
                "false" => &["alternative"],
                _ => &["consequence", "alternative"],
            };
            branches
                .iter()
                .filter_map(|field| value.child_by_field_name(*field))
                .find_map(trace)
        }
        _ => None,
    }
}

// Collect the contiguous fixed text at the start of the expression.
// Returning false tells the caller that later text cannot extend that prefix.
fn append_prefix<'t>(
    value: Node<'t>,
    source: &str,
    initialize: &impl Fn(Node<'t>) -> Option<Node<'t>>,
    prefix: &mut String,
    remaining: &mut usize,
) -> bool {
    if *remaining == 0 || prefix.len() >= 256 {
        return false;
    }
    *remaining -= 1;
    let Some(value) = unparenthesized(value) else {
        return false;
    };
    let mut append = |part| append_prefix(part, source, initialize, prefix, remaining);
    match value.kind() {
        "identifier" => initialize(value).is_some_and(append),
        "binary_expression"
            if value
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "+") =>
        {
            value.child_by_field_name("left").is_some_and(&mut append)
                && value.child_by_field_name("right").is_some_and(append)
        }
        "template_string" => {
            for part in meaningful_children(value) {
                if part.kind() != "string_fragment" || prefix.len() >= 256 {
                    return false;
                }
                prefix.push_str(text(part, source));
            }
            true
        }
        _ => {
            let Some(literal) = string_literal(value, source) else {
                return false;
            };
            prefix.push_str(literal);
            true
        }
    }
}

pub(in crate::analyzers::framework_checks) fn exact_http_origin(value: &str) -> bool {
    let Some((scheme, authority)) = value.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return false;
    }
    let (host, port) = if let Some(ipv6) = authority.strip_prefix('[') {
        let Some((address, tail)) = ipv6.split_once(']') else {
            return false;
        };
        if address.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if tail.is_empty() {
            return true;
        }
        return tail
            .strip_prefix(':')
            .is_some_and(|port| port.parse::<u16>().is_ok());
    } else {
        authority
            .split_once(':')
            .map_or((authority, None), |(host, port)| (host, Some(port)))
    };
    port.is_none_or(|port| port.parse::<u16>().is_ok())
        && host.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}
