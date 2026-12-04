use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::super::{location, text, Rule};
use super::super::package::{declaration_names, functions, local_names, package_declares, File};
use super::super::package::{
    direct_statements as statements, only_named_child as only, ordinary_children as parts,
};
use super::{direct_receive, empty_channel, imports_name, is_identifier};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "go-goroutine-blocked-on-local-channel",
    category: "correctness",
    subcategories: &["reliability.concurrency"],
    title: "Goroutine waits on a local channel with no sender or closer",
    message: "This goroutine creates an empty channel and immediately waits on it. Give the sender or closer ownership before the wait, or remove the receive if no peer is expected.",
    reference: "https://go.dev/ref/spec#Receive_operator",
};

pub(in crate::analyzers::framework_checks::go_cancel) fn findings(
    file: &File,
    peers: &[&File],
) -> Vec<AgentFinding> {
    if !file.source.contains("make")
        || !file.source.contains("go")
        || imports_name(file, "make")
        || peers.iter().any(|peer| package_declares(peer, "make"))
    {
        return Vec::new();
    }
    file.functions()
        .filter(|function| function.kind() == "function_declaration" && !function.has_error())
        .filter_map(|function| inspect(file, peers, function))
        .collect()
}

fn inspect(file: &File, peers: &[&File], function: Node<'_>) -> Option<AgentFinding> {
    let source = &file.source;
    let wrapper = statements(function.child_by_field_name("body")?)?;
    let [launch] = wrapper.as_slice() else {
        return None;
    };
    if launch.kind() != "go_statement" {
        return None;
    }
    let invocation = only(*launch)?;
    let closure = invocation.child_by_field_name("function")?;
    if invocation.kind() != "call_expression"
        || closure.kind() != "func_literal"
        || closure.child_by_field_name("result").is_some()
        || parts(invocation.child_by_field_name("arguments")?)
            .next()
            .is_some()
        || parts(closure.child_by_field_name("parameters")?)
            .next()
            .is_some()
    {
        return None;
    }
    let body = statements(closure.child_by_field_name("body")?)?;
    let [allocation, terminal] = body.as_slice() else {
        return None;
    };
    if terminal.kind() != "expression_statement" {
        return None;
    }
    let channel = empty_channel(*allocation, source)?;
    let locals = local_names(function, source);
    let declarations = declaration_names(function);
    let local_binding = |name| {
        locals.contains(name)
            || declarations
                .iter()
                .any(|binding| text(*binding, source) == name)
    };
    if local_binding("make") {
        return None;
    }
    // Only the fresh local channel exists before the terminal wait. This closed shape
    // excludes sends, closes, escapes, and alternate control-flow paths before the receive.
    let receive = if let Some(receive) = direct_receive(*terminal, channel, source) {
        receive
    } else {
        let call = only(*terminal)?;
        let callee = call.child_by_field_name("function")?;
        let helper = text(callee, source);
        if call.kind() != "call_expression"
            || callee.kind() != "identifier"
            || local_binding(helper)
            || imports_name(file, helper)
            || !is_identifier(
                only(call.child_by_field_name("arguments")?)?,
                channel,
                source,
            )
        {
            return None;
        }
        let make = only(allocation.child_by_field_name("right")?)?;
        let ty = parts(make.child_by_field_name("arguments")?).next()?;
        empty_struct_channel(ty)?;
        helper_receive(file, peers, helper)?
    };
    Some(RULE.finding(
        location(&file.path, *launch, source),
        vec![
            location(&file.path, *allocation, source),
            location(&file.path, receive, source),
        ],
    ))
}

fn helper_receive<'file>(
    file: &'file File,
    peers: &[&'file File],
    name: &str,
) -> Option<Node<'file>> {
    let mut declarations = functions(peers).filter(|(candidate, _, _)| *candidate == name);
    let (_, owner, helper) = declarations.next()?;
    if owner.path != file.path
        || declarations.next().is_some()
        || helper.has_error()
        || helper.child_by_field_name("result").is_some()
        || helper.child_by_field_name("type_parameters").is_some()
    {
        return None;
    }
    let parameter = only(helper.child_by_field_name("parameters")?)?;
    if parameter.kind() != "parameter_declaration" {
        return None;
    }
    let mut cursor = parameter.walk();
    let mut names = parameter.children_by_field_name("name", &mut cursor);
    let name = text(names.next()?, &file.source);
    let ty = parameter.child_by_field_name("type")?;
    if names.next().is_some() || name == "_" || ty.child(0)?.kind() != "<-" {
        return None;
    }
    empty_struct_channel(ty)?;
    let body = statements(helper.child_by_field_name("body")?)?;
    let [receive] = body.as_slice() else {
        return None;
    };
    if receive.kind() != "expression_statement" {
        return None;
    }
    direct_receive(*receive, name, &file.source)
}

fn empty_struct_channel(ty: Node<'_>) -> Option<()> {
    let element = ty.child_by_field_name("value")?;
    (ty.kind() == "channel_type"
        && element.kind() == "struct_type"
        && parts(only(element)?).next().is_none())
    .then_some(())
}
