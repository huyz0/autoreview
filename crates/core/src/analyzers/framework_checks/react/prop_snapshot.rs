use super::super::web::node_calls::{unparenthesized, BindingWrites, NodeCalls};
use super::super::{children, descendants, location, text, AgentFinding, Node, Rule};

const REACT: &[&str] = &["react"];

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "react-prop-state-stale-snapshot",
    category: "correctness",
    subcategories: &["frontend.react-state"],
    title: "React renders a state snapshot of a prop",
    message: "React uses this prop to initialize state once. The rendered value can become stale when the prop changes. Read the current prop during render if updates should be reflected.",
    reference: "https://react.dev/learn/choosing-the-state-structure#don-t-mirror-props-in-state",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if root.has_error() || !source.contains("react") {
        return Vec::new();
    }
    let inspect_hooks = source.contains("useState");
    let inspect_classes = source.contains("class") && source.contains("state");
    if !inspect_hooks && !inspect_classes {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, REACT);
    descendants(root)
        .filter_map(|node| match node.kind() {
            "variable_declarator" if inspect_hooks => {
                inspect_hook(path, source, node, &calls, &writes)
            }
            "class" | "class_declaration" if inspect_classes => {
                class::inspect(path, source, node, &calls, &writes)
            }
            _ => None,
        })
        .collect()
}

fn inspect_hook<'t>(
    path: &str,
    source: &str,
    declarator: Node<'t>,
    calls: &NodeCalls<'t, '_>,
    writes: &BindingWrites<'_>,
) -> Option<AgentFinding> {
    let (state, setter) = state_bindings(declarator)?;
    let body = declarator.parent()?.parent()?;
    let component = body.parent()?;
    let parameter = component_parameter(component, body, source)?;
    let hook = declarator.child_by_field_name("value")?;
    if hook.kind() != "call_expression"
        || calls.stable_api_method(hook, REACT, writes) != Some(("react", "useState"))
        || setter.is_some_and(|setter| setter_used(component, setter, calls, source))
    {
        return None;
    }
    let prop_value = prop_value(sole_part(hook.child_by_field_name("arguments")?)?)?;
    if parameter.kind() == "identifier"
        && props_escape_before_hook(body, parameter, hook, calls, source)
    {
        return None;
    }
    let (prop, prop_binding) = prop_binding(prop_value, parameter, calls, writes, source)?;
    if prop.starts_with("initial") || prop.starts_with("default") {
        return None;
    }
    let returned = parts(body).next_back()?;
    if returned.kind() != "return_statement"
        || returned.start_byte() <= hook.end_byte()
        || parts(body)
            .take_while(|part| *part != returned)
            .any(|part| matches!(part.kind(), "return_statement" | "throw_statement"))
    {
        return None;
    }
    let render = unparenthesized(sole_part(returned)?)?;
    if render.kind() != "jsx_element" {
        return None;
    }
    let rendered = descendants(render).find_map(|candidate| {
        if candidate.kind() != "jsx_expression" || !jsx_child_expression(candidate, render, source)
        {
            return None;
        }
        let value = unparenthesized(sole_part(candidate)?)?;
        (calls.unique_binding(value) == Some(state)).then_some(value)
    })?;
    Some(RULE.finding(
        location(path, hook, source),
        vec![
            location(path, prop_binding, source),
            location(path, rendered, source),
        ],
    ))
}

fn component_parameter<'t>(component: Node<'t>, body: Node<'t>, source: &str) -> Option<Node<'t>> {
    if component.child_by_field_name("body") != Some(body) || is_async(component) {
        return None;
    }
    let name = match component.kind() {
        "function_declaration" => component.child_by_field_name("name")?,
        "arrow_function" | "function_expression" => {
            let owner = component.parent()?;
            if owner.kind() != "variable_declarator" || !is_const(owner.parent()?) {
                return None;
            }
            owner.child_by_field_name("name")?
        }
        _ => return None,
    };
    if name.kind() != "identifier"
        || !text(name, source).starts_with(|c: char| c.is_ascii_uppercase())
    {
        return None;
    }
    let parameter = component
        .child_by_field_name("parameter")
        .or_else(|| parts(component.child_by_field_name("parameters")?).next())?;
    match parameter.kind() {
        "required_parameter" => parameter.child_by_field_name("pattern"),
        "identifier" | "object_pattern" => Some(parameter),
        _ => None,
    }
}

fn state_bindings(declarator: Node<'_>) -> Option<(Node<'_>, Option<Node<'_>>)> {
    if !is_const(declarator.parent()?) {
        return None;
    }
    let pattern = declarator.child_by_field_name("name")?;
    if pattern.kind() != "array_pattern" {
        return None;
    }
    let mut cursor = pattern.walk();
    let mut tokens = pattern
        .children(&mut cursor)
        .filter(|token| token.kind() != "comment");
    let state = tokens.nth(1)?;
    if state.kind() != "identifier" {
        return None;
    }
    match tokens.next()?.kind() {
        "]" => Some((state, None)),
        "," => {
            let second = tokens.next()?;
            match second.kind() {
                "]" => Some((state, None)),
                "identifier" => {
                    let after = tokens.next()?;
                    let close = if after.kind() == "," {
                        tokens.next()?
                    } else {
                        after
                    };
                    (close.kind() == "]").then_some((state, Some(second)))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn prop_value(argument: Node<'_>) -> Option<Node<'_>> {
    let argument = unparenthesized(argument)?;
    if !matches!(argument.kind(), "arrow_function" | "function_expression") {
        return Some(argument);
    }
    if is_async(argument)
        || argument.child_by_field_name("parameter").is_some()
        || parts(argument.child_by_field_name("parameters")?)
            .next()
            .is_some()
    {
        return None;
    }
    let body = argument.child_by_field_name("body")?;
    if body.kind() == "statement_block" {
        let returned = sole_part(body)?;
        if returned.kind() != "return_statement" {
            return None;
        }
        return unparenthesized(sole_part(returned)?);
    }
    unparenthesized(body)
}

fn prop_binding<'t, 's>(
    value: Node<'t>,
    parameter: Node<'t>,
    calls: &NodeCalls<'t, 's>,
    writes: &BindingWrites<'_>,
    source: &'s str,
) -> Option<(&'s str, Node<'t>)> {
    if parameter.kind() == "identifier" {
        let (receiver, name) = calls.member(value)?;
        return (calls.unique_binding(receiver) == Some(parameter)
            && !writes.member_changed(parameter, |modified| modified == name))
        .then_some((name, parameter));
    }
    if parameter.kind() != "object_pattern" || value.kind() != "identifier" {
        return None;
    }
    let binding = calls.unique_binding(value)?;
    if writes.reassigned(binding) {
        return None;
    }
    let owner = binding.parent()?;
    if owner == parameter && binding.kind() == "shorthand_property_identifier_pattern" {
        return Some((text(binding, source), binding));
    }
    if owner.kind() != "pair_pattern"
        || owner.parent() != Some(parameter)
        || owner.child_by_field_name("value") != Some(binding)
    {
        return None;
    }
    let key = owner.child_by_field_name("key")?;
    (key.kind() == "property_identifier").then(|| (text(key, source), binding))
}

fn setter_used<'t>(
    component: Node<'t>,
    setter: Node<'t>,
    calls: &NodeCalls<'t, '_>,
    source: &str,
) -> bool {
    let name = text(setter, source);
    descendants(component).any(|part| {
        matches!(part.kind(), "identifier" | "shorthand_property_identifier")
            && part != setter
            && text(part, source) == name
            && calls.unique_binding(part) == Some(setter)
    })
}

fn props_escape_before_hook<'t>(
    body: Node<'t>,
    parameter: Node<'t>,
    hook: Node<'t>,
    calls: &NodeCalls<'t, '_>,
    source: &str,
) -> bool {
    let name = text(parameter, source);
    descendants(body).any(|reference| {
        reference.start_byte() < hook.start_byte()
            && matches!(
                reference.kind(),
                "identifier" | "shorthand_property_identifier"
            )
            && text(reference, source) == name
            && calls.unique_binding(reference) == Some(parameter)
            && !reference.parent().is_some_and(|parent| {
                matches!(parent.kind(), "member_expression" | "subscript_expression")
                    && parent.child_by_field_name("object") == Some(reference)
            })
    })
}

fn jsx_child_expression(expression: Node<'_>, render: Node<'_>, source: &str) -> bool {
    for ancestor in std::iter::successors(expression.parent(), |node| node.parent()) {
        if ancestor.kind() != "jsx_element" {
            return false;
        }
        let Some(open) = ancestor.child_by_field_name("open_tag") else {
            return false;
        };
        // A custom component can discard or defer its children.
        if open.child_by_field_name("name").is_some_and(|name| {
            name.kind() != "identifier"
                || !text(name, source).starts_with(|letter: char| letter.is_ascii_lowercase())
        }) {
            return false;
        }
        if ancestor == render {
            return true;
        }
    }
    false
}

fn is_const(node: Node<'_>) -> bool {
    node.kind() == "lexical_declaration"
        && node.child(0).is_some_and(|token| token.kind() == "const")
}

fn is_async(node: Node<'_>) -> bool {
    node.children(&mut node.walk())
        .any(|token| token.kind() == "async")
}

fn parts(node: Node<'_>) -> impl DoubleEndedIterator<Item = Node<'_>> {
    children(node).filter(|part| part.kind() != "comment")
}

fn sole_part(node: Node<'_>) -> Option<Node<'_>> {
    let mut parts = parts(node);
    let only = parts.next()?;
    parts.next().is_none().then_some(only)
}

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn react_state_snapshot_links_the_same_prop_hook_and_visible_render_use() {
        let source = r#"
import React, { useState as state } from 'react';

export function Direct({ name: label }: { name: string }) {
    const [snapshot, unusedSetter] = state(label); // report
    function internal(unusedSetter: unknown) { consume(unusedSetter); }
    return <main><p>{snapshot}</p></main>;
}
export const Lazy = (props: { title: string }) => {
    const [snapshot] = React.useState(() => props.title); // report
    return <>{snapshot}</>;
};
export function ExplicitInitial({ initialLabel: label }: { initialLabel: string }) {
    const [snapshot] = state(label);
    return <span>{snapshot}</span>;
}
export function ExplicitDefault(props: { defaultLabel: string }) {
    const [snapshot] = state(props.defaultLabel);
    return <span>{snapshot}</span>;
}
export function Editable({ label }: { label: string }) {
    const [draft, setDraft] = state(label);
    return <button onClick={() => setDraft(label)}>{draft}</button>;
}
export function EscapedSetter({ label }: { label: string }) {
    const [snapshot, setSnapshot] = state(label);
    connect({ setSnapshot });
    return <span>{snapshot}</span>;
}
export function OmittedState({ label }: { label: string }) {
    const [, snapshot] = state(label);
    return <span>{snapshot}</span>;
}
export function ShadowHook({ label, state }: Props) {
    const [snapshot] = state(label);
    return <span>{snapshot}</span>;
}
export function DefersRender({ label }: { label: string }) {
    const [snapshot] = state(label);
    return <Button action={() => <span>{snapshot}</span>} />;
}
export function CurrentProp({ label }: { label: string }) {
    const [snapshot] = state(label);
    return <span>{label}</span>;
}
export function ChangesProp(props: { title: string }) {
    props.title = "derived";
    const [snapshot] = state(props.title);
    return <span>{snapshot}</span>;
}
export function ChangesBinding({ label }: { label: string }) {
    label = "derived";
    const [snapshot] = state(label);
    return <span>{snapshot}</span>;
}
export function Calculates(props: { title: string }) {
    const [snapshot] = state(() => format(props.title));
    return <span>{snapshot}</span>;
}
export function CustomChild({ label }: { label: string }) {
    const [snapshot] = state(label);
    return <main><Custom>{snapshot}</Custom></main>;
}
export function UnreachableRender({ label }: { label: string }) {
    const [snapshot] = state(label);
    return null;
    return <main>{snapshot}</main>;
}
export function PropObjectEscapes(props: { title: string }) {
    normalize(props);
    const [snapshot] = state(() => props.title);
    return <main>{snapshot}</main>;
}
export function DynamicGlobal() {
    const [snapshot] = state(() => props.title);
    return <span>{snapshot}</span>;
}
"#;
        let directory = tempfile::tempdir().unwrap();
        let filename = "prop_snapshot.tsx";
        std::fs::write(directory.path().join(filename), source).unwrap();
        let findings: Vec<_> = run_framework_checks(directory.path(), &[filename.into()])
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE.id))
            .collect();
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter_map(|(line, content)| content.ends_with("// report").then_some(line as u32 + 1))
            .collect();
        assert_eq!(
            findings
                .iter()
                .map(|finding| finding.location.range.start_line)
                .collect::<Vec<_>>(),
            expected,
        );
        for (finding, prop, render_line) in [
            (&findings[0], "label", expected[0] + 2),
            (&findings[1], "props", expected[1] + 1),
        ] {
            let evidence = finding.related_locations.as_deref().unwrap();
            assert_eq!(evidence.len(), 2);
            assert_eq!(evidence[0].snippet, prop);
            assert_eq!(
                evidence[0].range.start_line + 1,
                finding.location.range.start_line
            );
            assert_eq!(evidence[1].snippet, "snapshot");
            assert_eq!(evidence[1].range.start_line, render_line);
        }
    }
}
mod class;
