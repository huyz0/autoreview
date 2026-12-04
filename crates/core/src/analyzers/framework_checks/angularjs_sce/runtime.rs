use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::{children, descendants, location, text, Rule};
use super::{arguments, member_call, string_literal, BindingWrites, NodeCalls};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "angularjs-sce-trust-untrusted-input",
    category: "security",
    subcategories: &["xss"],
    title: "AngularJS trusts URL-derived data without contextual validation",
    message: "Apply the safeguards appropriate to this output context before trusting AngularJS location or route values.",
    reference: "https://docs.angularjs.org/api/ng/service/$sce",
};

const TRUST_METHODS: &[&str] = &[
    "trustAsCss",
    "trustAsHtml",
    "trustAsJs",
    "trustAsResourceUrl",
    "trustAsUrl",
];

const LOCATION_GETTERS: &[&str] = &["absUrl", "hash", "path", "search", "url"];

pub(super) struct Runtime<'a, 'tree, 'source> {
    path: &'a str,
    source: &'source str,
    assigned_locations: Vec<Node<'tree>>,
    injected: &'a [(Node<'tree>, &'source str)],
    calls: &'a NodeCalls<'tree, 'source>,
    writes: &'a BindingWrites<'source>,
}

impl<'a, 'tree, 'source> Runtime<'a, 'tree, 'source> {
    pub(super) fn inspect(
        path: &'a str,
        source: &'source str,
        body: Node<'tree>,
        injected: &'a [(Node<'tree>, &'source str)],
        calls: &'a NodeCalls<'tree, 'source>,
        writes: &'a BindingWrites<'source>,
    ) -> impl Iterator<Item = AgentFinding> + 'a
    where
        'tree: 'a,
        'source: 'a,
    {
        let runtime = Self {
            path,
            source,
            assigned_locations: descendants(body)
                .filter_map(|call| {
                    let (owner, method) = member_call(call, source)?;
                    if !LOCATION_GETTERS.contains(&method) || arguments(call)?.next().is_none() {
                        return None;
                    }
                    let binding = calls.unique_binding(owner)?;
                    injected
                        .contains(&(binding, "$location"))
                        .then_some(binding)
                })
                .collect(),
            injected,
            calls,
            writes,
        };
        descendants(body)
            .filter(|node| node.kind() == "call_expression")
            .filter_map(move |call| runtime.finding(call))
    }

    fn finding(&self, call: Node<'tree>) -> Option<AgentFinding> {
        let (receiver, method) = member_call(call, self.source)?;
        let sce = self.binding(receiver, "$sce")?;
        if self.writes.member_changed(sce, |member| member == method) {
            return None;
        }
        let mut args = arguments(call)?;
        let value = match method {
            "trustAs" => {
                let context = args.next()?;
                if !self.trust_context(context, sce) {
                    return None;
                }
                args.next()?
            }
            _ if TRUST_METHODS.contains(&method) => args.next()?,
            _ => return None,
        };
        if args.next().is_some() {
            return None;
        }
        let source = self.origin(value, 12)?;
        Some(RULE.finding(
            location(self.path, call, self.source),
            vec![location(self.path, source, self.source)],
        ))
    }

    fn binding(&self, receiver: Node<'tree>, name: &str) -> Option<Node<'tree>> {
        let binding = self.calls.unique_binding(receiver)?;
        self.injected.contains(&(binding, name)).then_some(binding)
    }

    fn trust_context(&self, node: Node<'tree>, sce: Node<'tree>) -> bool {
        if let Some(value) = string_literal(node, self.source) {
            return matches!(value, "css" | "html" | "js" | "resourceUrl" | "url");
        }
        let Some((owner, property)) = member(node, self.source) else {
            return false;
        };
        matches!(property, "CSS" | "HTML" | "JS" | "RESOURCE_URL" | "URL")
            && self.calls.unique_binding(owner) == Some(sce)
            && !self.writes.member_changed(sce, |name| name == property)
    }

    fn origin(&self, value: Node<'tree>, fuel: u8) -> Option<Node<'tree>> {
        if fuel == 0 {
            return None;
        }
        match value.kind() {
            "identifier" => {
                let initial = self.calls.stable_initializer(value, self.writes)?;
                self.origin(initial, fuel - 1)
            }
            "parenthesized_expression" => {
                let expression = children(value).find(|node| !node.is_extra())?;
                self.origin(expression, fuel - 1)
            }
            "member_expression" => {
                let (receiver, property) = member(value, self.source)?;
                if let Some(route) = self.binding(receiver, "$routeParams") {
                    return (!self.writes.member_changed(route, |name| name == property))
                        .then_some(value);
                }
                self.location_getter(receiver, |method| method == "search")?;
                Some(value)
            }
            "call_expression" => {
                self.location_getter(value, |method| method != "search")?;
                Some(value)
            }
            _ => None,
        }
    }

    fn location_getter(
        &self,
        value: Node<'tree>,
        appropriate: impl Fn(&str) -> bool,
    ) -> Option<()> {
        let (receiver, method) = member_call(value, self.source)?;
        let binding = self.binding(receiver, "$location")?;
        if !LOCATION_GETTERS.contains(&method)
            || !appropriate(method)
            || arguments(value)?.next().is_some()
            || self.writes.member_changed(binding, |_| true)
            || self.assigned_locations.contains(&binding)
        {
            return None;
        }
        Some(())
    }
}

fn member<'tree, 'source>(
    node: Node<'tree>,
    source: &'source str,
) -> Option<(Node<'tree>, &'source str)> {
    if node.kind() != "member_expression" {
        return None;
    }
    let property = node.child_by_field_name("property")?;
    Some((node.child_by_field_name("object")?, text(property, source)))
}
