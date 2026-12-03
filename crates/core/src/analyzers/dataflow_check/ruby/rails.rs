use std::collections::BTreeSet;

use autoreview_dataflow::{
    lower::ruby::{
        keyword_label, literal_options, RAILS_REFLECTION, RAILS_RENDER, RAILS_SYMBOL_TAP,
    },
    taint::TaintSpec,
};
use tree_sitter::Node;

use super::{children, constant_name, name};

const PARAMS: &str = "rails.params";
const COOKIES: &str = "rails.cookies";
const REQUEST_ENV: &str = "rails.request.env";

pub(in crate::analyzers) struct RequestSources<'a> {
    source: &'a str,
    cookies: bool,
    shadowed: BTreeSet<&'a str>,
    overrides: BTreeSet<&'a str>,
}

impl<'a> RequestSources<'a> {
    pub(in crate::analyzers) fn for_method(
        path: &str,
        method: Node<'_>,
        source: &'a str,
    ) -> Option<Self> {
        if method.kind() != "method" {
            return None;
        }
        let body = method.parent()?;
        let class = body.parent().filter(|node| node.kind() == "class")?;
        let superclass = class.child_by_field_name("superclass")?.named_child(0)?;
        let base = constant_name(superclass, source)?;
        let base = base.strip_prefix("::").unwrap_or(base);
        let application_controller = base.rsplit("::").next() == Some("ApplicationController")
            && (path.starts_with("app/controllers/") || path.contains("/app/controllers/"));
        if !application_controller
            && !matches!(base, "ActionController::Base" | "ActionController::API")
        {
            return None;
        }
        Some(Self {
            source,
            cookies: base != "ActionController::API",
            shadowed: locals(method, source),
            overrides: children(body)
                .filter(|node| node.kind() == "method")
                .filter_map(|method| name(method, source))
                .collect(),
        })
    }

    pub(super) fn applies(&self, spec: &TaintSpec) -> bool {
        spec.matches_read(PARAMS)
            || spec.matches_read(REQUEST_ENV)
            || (self.cookies && spec.matches_read(COOKIES))
    }

    pub(super) fn marker(&self, node: Node<'_>) -> Option<&'static str> {
        if self.is_params(node) {
            return Some(PARAMS);
        }
        if self.cookies
            && (self.accessor(node, "cookies")
                || self.getter(node).is_some_and(|(receiver, method)| {
                    method == "permanent"
                        && receiver.is_some_and(|jar| self.accessor(jar, "cookies"))
                }))
        {
            return Some(COOKIES);
        }
        if let Some((receiver, "env")) = self.getter(node) {
            if receiver.is_some_and(|request| self.accessor(request, "request")) {
                return Some(REQUEST_ENV);
            }
        }
        None
    }

    pub(in crate::analyzers) fn is_params(&self, node: Node<'_>) -> bool {
        self.accessor(node, "params")
    }

    pub(super) fn controller_call(
        &self,
        receiver: Option<Node<'_>>,
        method: Node<'_>,
    ) -> Option<String> {
        if receiver.is_some_and(|receiver| receiver.kind() != "self") {
            return None;
        }
        let name = method.utf8_text(self.source.as_bytes()).ok()?;
        if self.overrides.contains(name) {
            return None;
        }
        match name {
            "send_file" => Some("rails.controller.send_file".into()),
            "render" => self.render_selector(method.parent()?),
            _ => None,
        }
    }

    pub(super) fn reflection_call(
        &self,
        receiver: Option<Node<'_>>,
        method: Node<'_>,
    ) -> Option<String> {
        let receiver = receiver?;
        let call = method.parent()?;
        if call.child_by_field_name("block").is_some() {
            return None;
        }
        let name = method.utf8_text(self.source.as_bytes()).ok()?;
        if self.overrides.contains(name) {
            return None;
        }
        let mut arguments = call
            .child_by_field_name("arguments")
            .into_iter()
            .flat_map(children);
        let first = arguments.next();
        let arity = usize::from(first.is_some()) + arguments.count();
        match (name, arity) {
            ("classify" | "constantize" | "safe_constantize" | "to_sym" | "to_proc", 0) => {}
            ("method" | "public_method", 1)
                if first.is_some_and(|argument| {
                    !matches!(
                        argument.kind(),
                        "pair" | "splat_argument" | "hash_splat_argument" | "block_argument"
                    )
                }) => {}
            ("call", _)
                if self
                    .getter(receiver)
                    .is_some_and(|(_, name)| name == "to_proc") => {}
            ("tap", 1)
                if first.is_some_and(|argument| {
                    argument.kind() == "block_argument"
                        && children(argument)
                            .next()
                            .and_then(|operand| self.getter(operand))
                            .is_some_and(|(receiver, name)| receiver.is_some() && name == "to_sym")
                }) =>
            {
                return Some(RAILS_SYMBOL_TAP.into())
            }
            _ => return None,
        }
        Some(format!("{RAILS_REFLECTION}.{name}"))
    }

    fn render_selector(&self, call: Node<'_>) -> Option<String> {
        let args = call.child_by_field_name("arguments")?;
        let keywords: BTreeSet<_> = children(args)
            .chain(literal_options(args).into_iter().flat_map(children))
            .filter_map(|pair| keyword_label(pair, self.source.as_bytes()))
            .collect();
        if ["body", "plain", "html", "json", "xml", "js"]
            .iter()
            .any(|key| keywords.contains(key))
        {
            return None;
        }
        let first = children(args).next()?;
        let selector = match () {
            _ if keywords.contains("partial") => "partial",
            _ if keywords.contains("file") => "file",
            _ if keywords.contains("inline") || keywords.contains("renderable") => return None,
            _ if keywords.contains("template") => "template",
            _ if !matches!(first.kind(), "pair" | "hash" | "hash_splat_argument") => "positional",
            _ if keywords.contains("action") => "action",
            _ => return None,
        };
        Some(format!("{RAILS_RENDER}.{selector}"))
    }

    fn accessor(&self, node: Node<'_>, expected: &str) -> bool {
        if self.overrides.contains(expected) {
            return false;
        }
        if node.kind() == "identifier" {
            return !self.shadowed.contains(expected)
                && node.utf8_text(self.source.as_bytes()).ok() == Some(expected);
        }
        self.getter(node).is_some_and(|(receiver, method)| {
            method == expected && receiver.is_none_or(|receiver| receiver.kind() == "self")
        })
    }

    fn getter<'tree>(&self, node: Node<'tree>) -> Option<(Option<Node<'tree>>, &'a str)> {
        if node.kind() != "call" || node.child_by_field_name("block").is_some() {
            return None;
        }
        if node
            .child_by_field_name("arguments")
            .is_some_and(|args| children(args).next().is_some())
        {
            return None;
        }
        let receiver = node.child_by_field_name("receiver");
        let method = node
            .child_by_field_name("method")?
            .utf8_text(self.source.as_bytes())
            .ok()?;
        Some((receiver, method))
    }
}

fn locals<'a>(method: Node<'_>, source: &'a str) -> BTreeSet<&'a str> {
    let mut bindings = BTreeSet::new();
    if let Some(params) = method.child_by_field_name("parameters") {
        for parameter in children(params) {
            collect_binding(parameter, source, &mut bindings);
        }
    }
    let mut pending: Vec<_> = method.child_by_field_name("body").into_iter().collect();
    while let Some(node) = pending.pop() {
        match node.kind() {
            "class" | "module" | "method" | "singleton_method" => continue,
            "assignment" | "operator_assignment" => {
                if let Some(lhs) = node.child_by_field_name("left") {
                    collect_binding(lhs, source, &mut bindings);
                }
            }
            _ => {}
        }
        pending.extend(children(node));
    }
    bindings
}

fn collect_binding<'a>(node: Node<'_>, source: &'a str, bindings: &mut BTreeSet<&'a str>) {
    match node.kind() {
        "identifier" => {
            bindings.extend(node.utf8_text(source.as_bytes()).ok());
        }
        "keyword_parameter"
        | "optional_parameter"
        | "splat_parameter"
        | "hash_splat_parameter"
        | "block_parameter" => {
            bindings.extend(name(node, source));
        }
        "destructured_parameter" | "left_assignment_list" | "destructured_left_assignment" => {
            for binding in children(node) {
                collect_binding(binding, source, bindings);
            }
        }
        _ => {}
    }
}
