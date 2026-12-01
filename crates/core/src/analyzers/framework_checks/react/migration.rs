use super::super::web::is_function;
use super::super::web::node_calls::{string_literal, NodeCalls};
use super::super::{children, descendants, location, text, AgentFinding, Node, Rule};

pub(in crate::analyzers::framework_checks) const FIND_DOM_NODE: Rule = Rule {
    id: "react-dom-find-dom-node",
    category: "correctness",
    subcategories: &["frontend.react-migration"],
    title: "React DOM lookup uses findDOMNode",
    message: "This call resolves to react-dom's findDOMNode, which was removed in React 19. Attach a ref to the DOM element and use the referenced node.",
    reference: "https://react.dev/blog/2024/04/25/react-19-upgrade-guide#removed-reactdom-finddomnode",
};

pub(in crate::analyzers::framework_checks) const CLASS_LIFECYCLE: Rule = Rule {
    id: "react-class-unsafe-lifecycle",
    category: "design",
    subcategories: &["frontend.react-migration"],
    title: "React class declares an unsafe legacy lifecycle method",
    message: "Move this lifecycle work to the supported React API for its purpose. Initialize state in a field or constructor, and run effects after commit.",
    reference: "https://react.dev/reference/react/Component",
};

pub(in crate::analyzers::framework_checks) const STYLED_DURING_RENDER: Rule = Rule {
    id: "react-styled-component-created-during-render",
    category: "performance",
    subcategories: &["frontend.rendering"],
    title: "Styled component is recreated during render",
    message: "This render creates and returns a new styled component type. Define the component outside render and pass changing values as props so React can preserve the rendered subtree.",
    reference: "https://styled-components.com/docs/faqs#why-should-i-avoid-declaring-styled-components-in-the-render-method",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    let find_dom = source.contains("react-dom") && source.contains("findDOMNode");
    let lifecycle = source.contains("react") && source.contains("componentWill");
    let styled = source.contains("styled-components");
    if !(find_dom || lifecycle || styled) {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let mut findings = Vec::new();
    for node in descendants(root) {
        match node.kind() {
            "call_expression" => {
                if find_dom
                    && calls.resolve(node, &["react-dom"]) == Some(("react-dom", "findDOMNode"))
                {
                    findings.push(FIND_DOM_NODE.finding(location(path, node, source), Vec::new()));
                }
                if let Some((tag, usage)) = styled
                    .then(|| styled_render_site(node, &calls, source))
                    .flatten()
                {
                    findings.push(STYLED_DURING_RENDER.finding(
                        location(path, tag, source),
                        vec![location(path, usage, source)],
                    ));
                }
            }
            "class" | "class_declaration" | "abstract_class_declaration" if lifecycle => {
                inspect_class(path, source, node, &calls, &mut findings);
            }
            _ => {}
        }
    }
    findings
}

fn inspect_class<'t>(
    path: &str,
    source: &str,
    class: Node<'t>,
    calls: &NodeCalls<'t, '_>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(parent) = children(class)
        .find(|node| node.kind() == "class_heritage")
        .and_then(|heritage| {
            children(heritage).find(|node| !matches!(node.kind(), "comment" | "implements_clause"))
        })
    else {
        return;
    };
    let base = if parent.kind() == "extends_clause" {
        let Some(base) = parent.child_by_field_name("value") else {
            return;
        };
        base
    } else {
        parent
    };
    if !matches!(
        calls.resolve_reference(base, &["react"]),
        Some(("react", "Component" | "PureComponent"))
    ) {
        return;
    }
    for method in class
        .child_by_field_name("body")
        .into_iter()
        .flat_map(children)
    {
        if method.kind() != "method_definition" {
            continue;
        }
        let mut cursor = method.walk();
        if method
            .children(&mut cursor)
            .any(|node| matches!(node.kind(), "static" | "get" | "set") && !node.is_named())
        {
            continue;
        }
        let Some(name) = method.child_by_field_name("name") else {
            continue;
        };
        let name_text = string_literal(name, source).unwrap_or_else(|| text(name, source));
        match name_text.strip_prefix("UNSAFE_").unwrap_or(name_text) {
            "componentWillMount" | "componentWillReceiveProps" | "componentWillUpdate" => {
                findings.push(CLASS_LIFECYCLE.finding(
                    location(path, name, source),
                    vec![location(path, base, source)],
                ));
            }
            _ => {}
        }
    }
}

fn styled_render_site<'t>(
    node: Node<'t>,
    calls: &NodeCalls<'t, '_>,
    source: &str,
) -> Option<(Node<'t>, Node<'t>)> {
    if node.child_by_field_name("arguments")?.kind() != "template_string" {
        return None;
    }
    let tag = node.child_by_field_name("function")?;
    let factory = match tag.kind() {
        "member_expression" => {
            calls.resolve_reference(tag.child_by_field_name("object")?, &["styled-components"])
        }
        "call_expression" => calls.resolve(tag, &["styled-components"]),
        _ => None,
    };
    if !matches!(factory, Some(("styled-components", "default" | "styled"))) {
        return None;
    }
    let declaration = node.parent()?;
    if declaration.kind() != "variable_declarator"
        || declaration.parent()?.child_by_field_name("kind")?.kind() != "const"
    {
        return None;
    }
    let binding = declaration.child_by_field_name("name")?;
    if binding.kind() != "identifier" {
        return None;
    }
    let binding_scope = calls.binding_scope(binding)?;
    let render = enclosing_function(declaration)?;
    let render_name = if render.kind() == "arrow_function" || render.kind() == "function_expression"
    {
        render
            .parent()
            .filter(|parent| parent.kind() == "variable_declarator")
            .and_then(|parent| parent.child_by_field_name("name"))
            .or_else(|| render.child_by_field_name("name"))?
    } else {
        render.child_by_field_name("name")?
    };
    let name = text(render_name, source);
    if (render.kind() == "method_definition" && name != "render")
        || (render.kind() != "method_definition" && !name.starts_with(|c: char| c.is_uppercase()))
    {
        return None;
    }
    let usage = descendants(render)
        .filter(|node| {
            node.kind() == "return_statement" && enclosing_function(*node) == Some(render)
        })
        .flat_map(descendants)
        .filter(|node| {
            matches!(
                node.kind(),
                "jsx_opening_element" | "jsx_self_closing_element"
            )
        })
        .filter_map(|node| node.child_by_field_name("name"))
        .find(|usage| {
            text(*usage, source) == text(binding, source)
                && calls.binding_scope(*usage) == Some(binding_scope)
        })?;
    Some((tag, usage))
}

fn enclosing_function(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.parent(), |parent| parent.parent()).find(|node| {
        is_function(*node)
            || matches!(
                node.kind(),
                "generator_function" | "generator_function_declaration"
            )
    })
}
