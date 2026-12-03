use autoreview_langsupport::{parser_for, Language};
use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::{
    delivery, enables_entities, literal, literal_property, parser_method, parser_options,
    string_flow, string_literal, text, unparenthesized, BindingWrites, NodeCalls, Review, Rule,
    PACKAGES, SQL,
};
use crate::analyzers::framework_checks::descendants;
use crate::analyzers::framework_checks::web::node_vm::{self, Method};

const MODULES: &[&str] = &["vm", "node:vm", "libxmljs", "libxmljs2"];

pub(in crate::analyzers::framework_checks::request_sinks) const RULE: Rule = Rule {
    id: "node-libxml-entity-expansion-in-vm",
    subcategories: &["xml.entity-expansion"],
    title: "A Node VM program configures libxml entity substitution",
    message: "Disable entity substitution in the libxml parser used by the VM program.",
    reference: "https://nodejs.org/api/vm.html",
    ..SQL
};

pub(in crate::analyzers::framework_checks::request_sinks) fn vm_hint(source: &str) -> bool {
    ["runInContext", "runInNewContext", "compileFunction"]
        .into_iter()
        .any(|method| source.contains(method))
}

pub(in crate::analyzers::framework_checks::request_sinks) fn inspect_vm<'tree>(
    review: &Review<'tree, '_>,
    root: Node<'tree>,
) -> Vec<AgentFinding> {
    let writes = BindingWrites::new(root, &review.calls, MODULES);
    let Some(mut parser) = parser_for(Language::JavaScript) else {
        return Vec::new();
    };
    descendants(root)
        .filter(|call| call.kind() == "call_expression")
        .filter_map(|call| {
            let (program, context) = program_and_context(review, call, &writes)?;
            let code = decode(program, review.source)?;
            let tree = parser.parse(&code, None)?;
            let root = tree.root_node();
            if root.has_error() {
                return None;
            }
            let calls = NodeCalls::new(root, &code);
            let inner_writes = BindingWrites::new(root, &calls, &[]);
            let changed = modified_globals(root, &code, &calls)?;
            let binding = descendants(root)
                .filter(|inner| inner.kind() == "call_expression")
                .find_map(|inner| {
                    let member = unparenthesized(inner.child_by_field_name("function")?);
                    let receiver = unparenthesized(member.child_by_field_name("object")?);
                    if !calls.unshadowed(receiver) || changed.contains(text(receiver, &code)) {
                        return None;
                    }
                    let method = member
                        .child_by_field_name("property")
                        .map(|property| text(property, &code))
                        .or_else(|| string_literal(member.child_by_field_name("index")?, &code))?;
                    let (package, binding) = context_package(
                        review,
                        call,
                        context,
                        text(receiver, &code),
                        method,
                        &writes,
                    )?;
                    let args = delivery::arguments(inner)?;
                    let [_, options] = args.as_slice() else {
                        return None;
                    };
                    (parser_method(package, method)
                        && enables_entities(
                            &calls,
                            &code,
                            &inner_writes,
                            inner,
                            *options,
                            parser_options(package, method),
                        ))
                    .then_some(binding)
                })?;
            Some(review.finding(call, &RULE, "CWE-611", [program, binding]))
        })
        .collect()
}

pub(in crate::analyzers::framework_checks::request_sinks) fn program_and_context<'tree>(
    review: &Review<'tree, '_>,
    call: Node<'tree>,
    writes: &BindingWrites<'_>,
) -> Option<(Node<'tree>, Context<'tree>)> {
    let invocation = node_vm::invocation(&review.calls, call, writes)?;
    let args = invocation.arguments;
    let program = literal(&review.calls, writes, *args.first()?);
    let context = match invocation.method {
        Method::RunInNewContext => Context::Plain(*args.get(1)?),
        Method::RunInContext => Context::Contextified(*args.get(1)?),
        Method::CompileFunction => {
            let params = unparenthesized(*args.get(1)?);
            if params.kind() != "array" || string_flow::meaningful_children(params).next().is_some()
            {
                return None;
            }
            let options = review
                .calls
                .options_object(unparenthesized(*args.get(2)?), call)?;
            if let Some(extensions) = literal_property(options, "contextExtensions", review.source)?
            {
                if extensions.kind() != "array"
                    || string_flow::meaningful_children(extensions)
                        .next()
                        .is_some()
                {
                    return None;
                }
            }
            let context = literal_property(options, "parsingContext", review.source)??;
            Context::Contextified(context)
        }
        _ => return None,
    };
    Some((program, context))
}

#[derive(Clone, Copy)]
pub(in crate::analyzers::framework_checks::request_sinks) enum Context<'tree> {
    Plain(Node<'tree>),
    Contextified(Node<'tree>),
}

fn context_package<'tree>(
    review: &Review<'tree, '_>,
    at: Node<'tree>,
    context: Context<'tree>,
    name: &str,
    method: &str,
    writes: &BindingWrites<'_>,
) -> Option<(&'static str, Node<'tree>)> {
    let context = context_object(review, at, context, name, writes)?;
    let binding = literal_property(context, name, review.source)??;
    let package = review
        .calls
        .stable_namespace(binding, PACKAGES, method, writes)?;
    Some((package, binding))
}

pub(in crate::analyzers::framework_checks::request_sinks) fn context_object<'tree>(
    review: &Review<'tree, '_>,
    at: Node<'tree>,
    context: Context<'tree>,
    name: &str,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    Some(match context {
        Context::Plain(value) => context_value(review, at, value, name, writes)?,
        Context::Contextified(value) => {
            let candidate = context_value(review, at, value, name, writes)?;
            if review
                .calls
                .stable_api_method(candidate, node_vm::MODULES, writes)?
                .1
                != "createContext"
            {
                return None;
            }
            let args = delivery::arguments(candidate)?;
            if args.iter().any(|arg| arg.kind() == "spread_element") {
                return None;
            }
            context_value(review, candidate, *args.first()?, name, writes)?
        }
    })
}

fn context_value<'tree>(
    review: &Review<'tree, '_>,
    at: Node<'tree>,
    mut value: Node<'tree>,
    name: &str,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    for _ in 0..12 {
        value = unparenthesized(value);
        if value.kind() != "identifier" {
            return Some(value);
        }
        let binding = review.calls.unique_reference_binding(value)?;
        if writes.member_changed(binding, |field| field == "__proto__" || field == name) {
            return None;
        }
        value = review.calls.unescaped_const_initializer(value, at)?;
    }
    None
}

pub(in crate::analyzers::framework_checks::request_sinks) fn modified_globals<'tree, 'source>(
    root: Node<'tree>,
    code: &'source str,
    calls: &NodeCalls<'tree, '_>,
) -> Option<std::collections::HashSet<&'source str>> {
    let mut names = std::collections::HashSet::new();
    let targets = descendants(root).filter_map(|node| match node.kind() {
        "assignment_expression" | "augmented_assignment_expression" => {
            node.child_by_field_name("left")
        }
        "update_expression" => node.child_by_field_name("argument"),
        "call_expression" => {
            let (object, method) = calls.member(node.child_by_field_name("function")?)?;
            let changes_object = match text(object, code) {
                "Object" => matches!(
                    method,
                    "assign" | "defineProperty" | "defineProperties" | "setPrototypeOf"
                ),
                "Reflect" => matches!(
                    method,
                    "set" | "deleteProperty" | "defineProperty" | "setPrototypeOf"
                ),
                _ => false,
            };
            (changes_object && calls.unshadowed(object)).then_some(())?;
            super::super::first_argument(node)
        }
        "unary_expression"
            if node
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "delete") =>
        {
            node.child_by_field_name("argument")
        }
        _ => None,
    });
    for target in targets.flat_map(descendants) {
        let mut receiver = unparenthesized(target);
        while let Some(object) = receiver.child_by_field_name("object") {
            let object = unparenthesized(object);
            if object.kind() == "this"
                || (matches!(text(object, code), "globalThis" | "global")
                    && calls.unshadowed(object))
            {
                let member = receiver
                    .child_by_field_name("property")
                    .map(|field| text(field, code))
                    .or_else(|| string_literal(receiver.child_by_field_name("index")?, code))?;
                names.insert(member);
            }
            receiver = object;
        }
        if receiver == target
            && (receiver.kind() == "this"
                || (matches!(text(receiver, code), "globalThis" | "global")
                    && calls.unshadowed(receiver)))
        {
            return None;
        }
        if calls.unshadowed(receiver) {
            names.insert(text(receiver, code));
        }
    }
    Some(names)
}

pub(in crate::analyzers::framework_checks::request_sinks) fn decode(
    node: Node<'_>,
    source: &str,
) -> Option<String> {
    if node.kind() != "string" || node.byte_range().len() > 64 * 1024 {
        return None;
    }
    let mut decoded = String::new();
    for part in string_flow::meaningful_children(node) {
        let raw = text(part, source);
        match part.kind() {
            "string_fragment" => decoded.push_str(raw),
            "escape_sequence" => {
                if let Some(character) = decode_escape(raw)? {
                    decoded.push(character);
                }
            }
            _ => return None,
        }
    }
    Some(decoded)
}

fn decode_escape(raw: &str) -> Option<Option<char>> {
    let contents = raw.strip_prefix('\\')?;
    let character = match contents {
        "\n" | "\r" | "\r\n" => return Some(None),
        "n" => '\n',
        "r" => '\r',
        "t" => '\t',
        "b" => '\u{8}',
        "f" => '\u{c}',
        "v" => '\u{b}',
        "0" => '\0',
        "'" => '\'',
        "\"" => '"',
        "\\" => '\\',
        value if value.starts_with('x') && value.len() == 3 => {
            char::from_u32(u32::from_str_radix(&value[1..], 16).ok()?)?
        }
        value if value.starts_with('u') && value.len() == 5 => {
            char::from_u32(u32::from_str_radix(&value[1..], 16).ok()?)?
        }
        _ => return None,
    };
    Some(Some(character))
}
