use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::web::string_flow;
use super::{
    children, descendants, location, text,
    web::{
        first_argument, named_imports,
        node_calls::{BindingWrites, NodeCalls},
    },
    Rule,
};

const MODULE: &str = "@angular/platform-browser";
const METHODS: &[&str] = &[
    "bypassSecurityTrustHtml",
    "bypassSecurityTrustStyle",
    "bypassSecurityTrustScript",
    "bypassSecurityTrustResourceUrl",
    "bypassSecurityTrustUrl",
];

pub(super) const RULE: Rule = Rule {
    id: "typescript-angular-domsanitizer-bypass",
    category: "security",
    subcategories: &["xss"],
    title: "Angular trusts a value derived from a string parameter",
    message: "Review the provenance of this value. Prefer Angular's normal sanitization or validate the value for the exact context before bypassing sanitization.",
    reference: "https://angular.dev/api/platform-browser/DomSanitizer",
};

pub(super) fn inspect(path: &str, source: &str, root: Node<'_>) -> Vec<AgentFinding> {
    if !source.contains(MODULE) || !source.contains("bypassSecurityTrust") {
        return Vec::new();
    }
    let types: Vec<_> = named_imports(root, source, MODULE)
        .filter_map(|(imported, local)| (imported == "DomSanitizer").then_some(local))
        .collect();
    if types.is_empty() {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, &[]);
    descendants(root)
        .filter(|node| node.kind() == "call_expression")
        .filter_map(|call| {
            let method = call.child_by_field_name("function")?;
            let property = method.child_by_field_name("property")?;
            if !METHODS.contains(&text(property, source)) {
                return None;
            }
            let receiver = method.child_by_field_name("object")?;
            let owner = instance_owner(receiver, source)?;
            let field = this_field(receiver, source)?;
            if !injected_field(owner, field, &types, root, source)
                || !stable_field(owner, field, source)
            {
                return None;
            }
            let argument = first_argument(call)?;
            let origin = string_flow::origin(&calls, argument, 12, &|value, _| {
                let binding = calls.unique_binding(value)?;
                let param = binding.parent()?;
                (param.kind() == "required_parameter"
                    && param.child_by_field_name("pattern") == Some(binding)
                    && parameter_type(param).is_some_and(|ty| text(ty, source) == "string")
                    && !writes.reassigned(binding))
                .then_some(binding)
            })?;
            Some(RULE.finding(
                location(path, call, source),
                vec![location(path, origin, source)],
            ))
        })
        .collect()
}

fn instance_owner<'t>(site: Node<'t>, source: &str) -> Option<Node<'t>> {
    for node in std::iter::successors(site.parent(), Node::parent) {
        match node.kind() {
            "method_definition" => {
                if text(node, source).trim_start().starts_with("static ")
                    || tokens(node).any(|token| token.kind() == "static")
                {
                    return None;
                }
                return node.parent().filter(|parent| parent.kind() == "class_body");
            }
            "function_expression"
            | "function_declaration"
            | "generator_function"
            | "generator_function_declaration"
            | "class_body" => return None,
            _ => {}
        }
    }
    None
}

fn this_field<'s>(node: Node<'_>, source: &'s str) -> Option<&'s str> {
    (node.kind() == "member_expression" && node.child_by_field_name("object")?.kind() == "this")
        .then(|| {
            node.child_by_field_name("property")
                .map(|part| text(part, source))
        })?
}

fn tokens(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.child_count()).filter_map(move |index| node.child(index))
}

fn parameter_type(param: Node<'_>) -> Option<Node<'_>> {
    children(param.child_by_field_name("type")?).find(|node| node.kind() != "comment")
}

fn injected_field(
    owner: Node<'_>,
    field: &str,
    types: &[&str],
    root: Node<'_>,
    source: &str,
) -> bool {
    if children(owner).any(|member| {
        ["name", "property"].into_iter().any(|key| {
            member
                .child_by_field_name(key)
                .is_some_and(|name| text(name, source) == field)
        })
    }) {
        return false;
    }
    children(owner)
        .filter(|member| member.kind() == "method_definition")
        .filter(|method| {
            method
                .child_by_field_name("name")
                .is_some_and(|name| text(name, source) == "constructor")
        })
        .filter_map(|method| method.child_by_field_name("parameters"))
        .flat_map(children)
        .any(|param| {
            param.kind() == "required_parameter"
                && param
                    .child_by_field_name("pattern")
                    .is_some_and(|name| name.kind() == "identifier" && text(name, source) == field)
                && param.child_by_field_name("value").is_none()
                && !children(param).any(|node| node.kind() == "decorator")
                && tokens(param)
                    .any(|node| matches!(node.kind(), "accessibility_modifier" | "readonly"))
                && parameter_type(param).is_some_and(|ty| {
                    let name = text(ty, source);
                    ty.kind() == "type_identifier"
                        && types.contains(&name)
                        && !descendants(root).any(|node| {
                            matches!(
                                node.kind(),
                                "type_alias_declaration"
                                    | "interface_declaration"
                                    | "class_declaration"
                                    | "abstract_class_declaration"
                                    | "enum_declaration"
                                    | "internal_module"
                                    | "type_parameter"
                                    | "import_alias"
                            ) && node
                                .child_by_field_name("name")
                                .or_else(|| children(node).next())
                                .is_some_and(|declared| text(declared, source) == name)
                        })
                })
        })
}

// Reject escapes and overrides. The field may be used only as the receiver
// of an ordinary sanitizer call within its owning class.
fn stable_field(owner: Node<'_>, field: &str, source: &str) -> bool {
    !descendants(owner)
        .filter(|node| node.kind() == "this")
        .any(|node| {
            if instance_owner(node, source) != Some(owner) {
                return false;
            }
            let Some(access) = node.parent() else {
                return true;
            };
            let Some(name) = this_field(access, source) else {
                return true;
            };
            if name != field {
                return false;
            }
            let Some(method) = access.parent().filter(|node| {
                node.kind() == "member_expression"
                    && node.child_by_field_name("object") == Some(access)
            }) else {
                return true;
            };
            let Some(property) = method.child_by_field_name("property") else {
                return true;
            };
            let property = text(property, source);
            !(property == "sanitize" || METHODS.contains(&property))
                || !method.parent().is_some_and(|call| {
                    call.kind() == "call_expression"
                        && call.child_by_field_name("function") == Some(method)
                })
        })
}
