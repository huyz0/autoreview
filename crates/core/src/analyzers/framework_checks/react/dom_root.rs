use super::super::web::node_calls::{unparenthesized, BindingWrites, NodeCalls};
use super::{children, descendants, location, text, AgentFinding, Node, Rule};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "react-dom-render-after-root-unmount",
    category: "correctness",
    subcategories: &["frontend.render-lifecycle"],
    title: "React DOM root is rendered after unmount",
    message: "An unmounted React root cannot render again. Create a new root for this container before rendering.",
    reference: "https://react.dev/reference/react-dom/client/createRoot#root-unmount",
};

const CLIENT: &[&str] = &["react-dom/client"];

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains("react-dom/client") || !source.contains("unmount") {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, CLIENT);
    let mut findings = Vec::new();
    for block in descendants(root).filter(|n| matches!(n.kind(), "program" | "statement_block")) {
        let mut statements = children(block).filter(|n| n.kind() != "comment");
        let Some(first) = statements.next() else {
            continue;
        };
        let Some(second) = statements.next() else {
            continue;
        };
        let mut preceding = (first, second);
        for statement in statements {
            let (declaration, unmount) = preceding;
            preceding = (unmount, statement);
            let Some(render) =
                render_after_unmount(declaration, unmount, statement, &calls, &writes, source)
            else {
                continue;
            };
            findings.push(RULE.finding(
                location(path, render, source),
                vec![location(path, unmount, source)],
            ));
        }
    }
    findings
}

fn render_after_unmount<'t>(
    declaration: Node<'t>,
    unmount: Node<'t>,
    render: Node<'t>,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
    source: &str,
) -> Option<Node<'t>> {
    let (receiver, _) = direct_call(unmount, "unmount", source)?;
    let (render_receiver, render_call) = direct_call(render, "render", source)?;
    let binding = calls.unique_binding(receiver)?;
    if calls.unique_binding(render_receiver) != Some(binding)
        || writes.member_changed(binding, |member| matches!(member, "render" | "unmount"))
    {
        return None;
    }
    let declarator = binding.parent()?;
    if declarator.kind() != "variable_declarator"
        || declarator.child_by_field_name("name") != Some(binding)
        || declarator.parent() != Some(declaration)
        || declaration.child(0)?.kind() != "const"
        || children(declaration)
            .filter(|node| node.kind() == "variable_declarator")
            .count()
            != 1
    {
        return None;
    }
    let initializer = unparenthesized(declarator.child_by_field_name("value")?)?;
    (initializer.kind() == "call_expression"
        && matches!(
            calls.stable_api_method(initializer, CLIENT, writes),
            Some((_, "createRoot" | "hydrateRoot"))
        ))
    .then_some(render_call)
}

fn direct_call<'t>(
    statement: Node<'t>,
    method: &str,
    source: &str,
) -> Option<(Node<'t>, Node<'t>)> {
    if statement.kind() != "expression_statement" {
        return None;
    }
    let call = unparenthesized(children(statement).find(|node| node.kind() != "comment")?)?;
    let member = call.child_by_field_name("function")?;
    let receiver = unparenthesized(member.child_by_field_name("object")?)?;
    (call.kind() == "call_expression"
        && member.kind() == "member_expression"
        && receiver.kind() == "identifier"
        && text(member.child_by_field_name("property")?, source) == method)
        .then_some((receiver, call))
}
