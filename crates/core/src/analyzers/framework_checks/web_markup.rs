use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::web::ambient::{Ambient, Environment};
use super::web::browser_url::BrowserUrl;
use super::web::node_calls::{property, BindingWrites, NodeCalls};
use super::{children, descendants, location, text, Rule};

pub(super) const DOM_RULE: Rule = Rule {
    id: "web-url-input-to-dom-html",
    category: "security",
    subcategories: &["output.html"],
    title: "Browser parses URL-derived text as HTML",
    message: "Use textContent for text. When HTML is required, sanitize the URL-derived value with an HTML sanitizer before writing it.",
    reference: "https://developer.mozilla.org/en-US/docs/Web/API/Element/innerHTML",
};

pub(super) const REACT_RULE: Rule = Rule {
    id: "react-url-input-to-raw-html",
    title: "React renders URL input through dangerouslySetInnerHTML",
    message: "Render the URL-derived value as React text or sanitize it with an HTML sanitizer before using dangerouslySetInnerHTML.",
    reference: "https://react.dev/reference/react-dom/components/common#dangerously-setting-the-inner-html",
    ..DOM_RULE
};

pub(super) const REACT_MARKDOWN_RULE: Rule = Rule {
    id: "react-markdown-url-input-to-raw-html",
    title: "React Markdown parses URL input with the raw HTML plugin",
    message: "Remove rehype-raw for URL-derived Markdown, or sanitize the resulting HTML with rehype-sanitize after raw HTML parsing.",
    reference: "https://github.com/remarkjs/react-markdown#security",
    ..DOM_RULE
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let react_markdown = source.contains("react-markdown") && source.contains("rehype-raw");
    if !source.contains("location")
        || !(react_markdown
            || [
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "dangerouslySetInnerHTML",
            ]
            .into_iter()
            .any(|sink| source.contains(sink)))
    {
        return Vec::new();
    }
    let context = Markup {
        source,
        calls: NodeCalls::new(root, source),
        react_markdown,
    };
    let writes = BindingWrites::new(root, &context.calls, &[]);
    let ambient = Ambient::new(root, &context.calls, source, &writes, Environment::Browser);
    let origins = BrowserUrl::new(root, &context.calls, source, &writes, &ambient);
    descendants(root)
        .filter_map(|node| {
            let (rule, value) = context.sink(node)?;
            let origin = origins.origin(value, 16)?;
            let mut finding = rule.finding(
                location(path, node, source),
                vec![location(path, origin, source)],
            );
            finding
                .meta
                .get_or_insert_with(Default::default)
                .insert("cwe".into(), serde_json::json!(["CWE-79"]));
            Some(finding)
        })
        .collect()
}

struct Markup<'t, 's> {
    source: &'s str,
    calls: NodeCalls<'t, 's>,
    react_markdown: bool,
}

impl<'t> Markup<'t, '_> {
    fn sink(&self, node: Node<'t>) -> Option<(&'static Rule, Node<'t>)> {
        match node.kind() {
            "assignment_expression" => {
                let (receiver, prop) = self.calls.member(node.child_by_field_name("left")?)?;
                (matches!(prop, "innerHTML" | "outerHTML") && self.dom_element(receiver, 8))
                    .then_some((&DOM_RULE, node.child_by_field_name("right")?))
            }
            "call_expression" => {
                let (receiver, method) =
                    self.calls.member(node.child_by_field_name("function")?)?;
                if method != "insertAdjacentHTML" || !self.dom_element(receiver, 8) {
                    return None;
                }
                let value = children(node.child_by_field_name("arguments")?)
                    .filter(|node| node.kind() != "comment")
                    .take_while(|node| node.kind() != "spread_element")
                    .nth(1)?;
                Some((&DOM_RULE, value))
            }
            "jsx_opening_element" | "jsx_self_closing_element" => self
                .react_raw_html(node)
                .map(|value| (&REACT_RULE, value))
                .or_else(|| {
                    self.react_markdown_html(node)
                        .map(|value| (&REACT_MARKDOWN_RULE, value))
                }),
            _ => None,
        }
    }

    fn react_raw_html(&self, node: Node<'t>) -> Option<Node<'t>> {
        let tag = node.child_by_field_name("name")?;
        if tag.kind() != "identifier"
            || !text(tag, self.source)
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        {
            return None;
        }
        for attribute in children(node).rev() {
            if attribute.kind() == "jsx_expression" {
                return None;
            }
            if attribute.kind() != "jsx_attribute" {
                continue;
            }
            let mut parts = children(attribute).filter(|part| part.kind() != "comment");
            if text(parts.next()?, self.source) != "dangerouslySetInnerHTML" {
                continue;
            }
            let expression = parts.next()?.named_child(0)?;
            let object = self.calls.options_object(expression, attribute)?;
            return Some(property(object, "__html", self.source)?.1);
        }
        None
    }

    fn react_markdown_html(&self, node: Node<'t>) -> Option<Node<'t>> {
        const MARKDOWN: &[&str] = &["react-markdown"];
        const RAW: &[&str] = &["rehype-raw"];

        if !self.react_markdown {
            return None;
        }
        let tag = node.child_by_field_name("name")?;
        if tag.kind() != "identifier"
            || self.calls.resolve_reference(tag, MARKDOWN) != Some(("react-markdown", "default"))
        {
            return None;
        }

        let mut plugins = None;
        let mut input = None;
        for attribute in children(node) {
            match attribute.kind() {
                "jsx_expression" => return None,
                "jsx_attribute" => {}
                _ => continue,
            }
            let mut parts = children(attribute).filter(|part| part.kind() != "comment");
            let slot = match text(parts.next()?, self.source) {
                "rehypePlugins" => &mut plugins,
                "children" => &mut input,
                "allowElement"
                | "allowedElements"
                | "disallowedElements"
                | "components"
                | "remarkPlugins"
                | "remarkRehypeOptions"
                | "skipHtml"
                | "unwrapDisallowed"
                | "urlTransform" => return None,
                _ => continue,
            };
            if slot.replace(jsx_expression_value(parts.next()?)?).is_some() {
                return None;
            }
        }

        let plugins = plugins.filter(|value| value.kind() == "array")?;
        let mut entries = children(plugins).filter(|entry| entry.kind() != "comment");
        if self.calls.resolve_reference(entries.next()?, RAW) != Some(("rehype-raw", "default"))
            || entries.next().is_some()
        {
            return None;
        }

        if node.kind() == "jsx_opening_element" {
            let parent = node
                .parent()
                .filter(|parent| parent.kind() == "jsx_element")?;
            for child in children(parent) {
                match child.kind() {
                    "jsx_opening_element" | "jsx_closing_element" => {}
                    "jsx_text"
                        if text(child, self.source).trim().is_empty()
                            && text(child, self.source).contains('\n') => {}
                    "jsx_expression" if input.is_none() => {
                        input = Some(jsx_expression_value(child)?)
                    }
                    _ => return None,
                }
            }
        }
        input
    }

    fn dom_element(&self, node: Node<'t>, fuel: usize) -> bool {
        if fuel == 0 {
            return false;
        }
        if let Some(value) = self.calls.const_initializer(node) {
            return self.dom_element(value, fuel - 1);
        }
        if node.kind() != "call_expression" {
            return false;
        }
        node.child_by_field_name("function")
            .and_then(|target| self.calls.member(target))
            .is_some_and(|(receiver, method)| {
                self.browser_global(receiver, "document")
                    && matches!(method, "getElementById" | "querySelector" | "createElement")
            })
    }

    fn browser_global(&self, node: Node<'t>, expected: &str) -> bool {
        self.global(node, expected)
            || self
                .calls
                .member(node)
                .is_some_and(|(receiver, prop)| prop == expected && self.global(receiver, "window"))
    }

    fn global(&self, node: Node<'t>, name: &str) -> bool {
        text(node, self.source) == name && self.calls.unshadowed(node)
    }
}

fn jsx_expression_value(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "jsx_expression" {
        return None;
    }
    children(node).find(|child| child.kind() != "comment")
}
