use std::collections::HashSet;

use tree_sitter::Node;

use super::ambient::Ambient;
use super::node_calls::{string_literal, unparenthesized, BindingWrites, NodeCalls};
use super::{first_argument, string_flow};
use crate::analyzers::framework_checks::descendants;

pub(in crate::analyzers::framework_checks) struct BrowserUrl<'a, 'tree, 'source> {
    calls: &'a NodeCalls<'tree, 'source>,
    source: &'source str,
    writes: &'a BindingWrites<'source>,
    ambient: &'a Ambient<'a, 'tree, 'source>,
    query_writes: HashSet<usize>,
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
            &|node| self.calls.stable_initializer(node, self.writes),
            &|node, remaining| self.source_expression(node, remaining),
        )
    }

    // Raw location.search, hash and href have browser-provided structure.
    // A query lookup can instead yield an arbitrary complete string.
    pub fn query_lookup(&self, node: Node<'tree>, fuel: usize) -> Option<Node<'tree>> {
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
            node = self.calls.stable_initializer(node, self.writes)?;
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
