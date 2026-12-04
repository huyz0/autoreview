use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::Rule;
use super::{Hierarchy, Java, bindings, children, descendants, jdk};

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-permissive-cors",
    category: "security",
    subcategories: &["web.cors"],
    title: "Java declares a permissive CORS origin",
    message: "This Servlet response declares a wildcard CORS origin for credential-free reads. Use an explicit origin allowlist for endpoints intended for specific clients.",
    reference: "https://fetch.spec.whatwg.org/#cors-check",
};

const ORIGIN_HEADER: &str = "Access-Control-Allow-Origin";
const RESPONSE_TYPES: &[&str] = &[
    "jakarta.servlet.http.HttpServletResponse",
    "javax.servlet.http.HttpServletResponse",
];

enum Origin {
    Wildcard,
    Opaque,
}

enum Header<'tree> {
    Absent,
    Single(Option<(Origin, Node<'tree>)>),
    Unknown,
}

impl<'tree> Header<'tree> {
    fn write(
        self,
        java: &Java<'tree>,
        call: Node<'tree>,
        args: &[Node<'tree>],
        replace: bool,
    ) -> Self {
        let [name, value] = args else {
            return Self::Unknown;
        };
        let Some(name) = unparenthesized(*name).and_then(|name| jdk::literal(java, name)) else {
            return Self::Unknown;
        };
        if !name.eq_ignore_ascii_case(ORIGIN_HEADER) {
            return self;
        }
        if !replace && !matches!(self, Self::Absent) {
            return Self::Unknown;
        }
        let origin = match unparenthesized(*value).and_then(|value| jdk::literal(java, value)) {
            Some("*") => Some(Origin::Wildcard),
            Some("null") => Some(Origin::Opaque),
            Some(_) => None,
            None => return Self::Unknown,
        };
        Self::Single(origin.map(|origin| (origin, call)))
    }
}

pub(super) fn findings<'tree>(java: &Java<'tree>, types: &Hierarchy) -> Vec<AgentFinding> {
    let mut findings: Vec<_> = descendants(java.root)
        .filter_map(|node| match node.kind() {
            "method_declaration" if !node.has_error() => inspect_method(java, types, node),
            "method_invocation" => configured_wildcard(java, node),
            _ => None,
        })
        .collect();
    for finding in &mut findings {
        if let Some(meta) = &mut finding.meta {
            meta.insert("cwe".into(), serde_json::json!(["CWE-942"]));
        }
    }
    findings
}

fn configured_wildcard<'tree>(java: &Java<'tree>, call: Node<'tree>) -> Option<AgentFinding> {
    if !matches!(
        java.field(call, "name")?,
        "allowedOrigins" | "addAllowedOrigin"
    ) || call.child_by_field_name("object").is_none()
    {
        return None;
    }
    let mut values =
        children(call.child_by_field_name("arguments")?).filter(|value| !value.is_extra());
    let value = values.next()?;
    if values.next().is_some() || jdk::literal(java, value) != Some("*") {
        return None;
    }
    let mut finding = RULE.finding(java.location(call), Vec::new());
    finding.message = "This wildcard origin allows cross-origin reads from any origin for requests without browser credentials. Use an explicit origin allowlist for endpoints intended for specific clients.".into();
    Some(finding)
}

fn inspect_method<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    method: Node<'tree>,
) -> Option<AgentFinding> {
    let mut responses = children(method.child_by_field_name("parameters")?).filter(|parameter| {
        parameter.kind() == "formal_parameter"
            && parameter
                .child_by_field_name("type")
                .is_some_and(|ty| is_response_type(java, types, ty))
    });
    let parameter = responses.next()?;
    if responses.next().is_some() {
        return None;
    }
    let mut aliases = vec![parameter.child_by_field_name("name")?];
    let mut state = Header::Absent;
    let body = method.child_by_field_name("body")?;
    for statement in children(body) {
        if let Some(binding) = response_alias(java, types, statement, &aliases) {
            aliases.push(binding);
            continue;
        }
        if let Some(call) = response_call(java, statement, &aliases) {
            let args: Vec<_> = children(call.child_by_field_name("arguments")?)
                .filter(|arg| !arg.is_extra())
                .collect();
            if args
                .iter()
                .any(|arg| mentions_response(java, *arg, &aliases))
            {
                return None;
            }
            match java.field(call, "name")? {
                "setHeader" => state = state.write(java, call, &args, true),
                "addHeader" => state = state.write(java, call, &args, false),
                "reset" if args.is_empty() => state = Header::Absent,
                "flushBuffer" if args.is_empty() => break,
                "setStatus"
                | "setContentType"
                | "setCharacterEncoding"
                | "setLocale"
                | "setContentLength"
                | "setContentLengthLong"
                | "setBufferSize"
                | "addCookie"
                | "resetBuffer" => {}
                _ => return None,
            }
            continue;
        }
        // A response passed to an unknown consumer, reassigned, or conditionally
        // modified no longer has a proven final header in this method.
        if statement.kind() == "throw_statement" || mentions_response(java, statement, &aliases) {
            return None;
        }
        if statement.kind() == "return_statement" {
            break;
        }
    }
    let Header::Single(Some((origin, anchor))) = state else {
        return None;
    };
    let mut finding = RULE.finding(java.location(anchor), vec![java.location(parameter)]);
    if matches!(origin, Origin::Opaque) {
        finding.message = "This Servlet response declares the literal null CORS origin, which can match opaque origins. Use an explicit origin allowlist for endpoints intended for specific clients.".into();
    }
    Some(finding)
}

fn is_response_type<'tree>(java: &Java<'tree>, types: &Hierarchy, ty: Node<'tree>) -> bool {
    RESPONSE_TYPES
        .iter()
        .any(|qualified| jdk::type_name_is(java, types, ty, qualified))
}

fn response_alias<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    statement: Node<'tree>,
    aliases: &[Node<'tree>],
) -> Option<Node<'tree>> {
    if statement.kind() != "local_variable_declaration" {
        return None;
    }
    let ty = statement.child_by_field_name("type")?;
    if java.text(ty) != "var" && !is_response_type(java, types, ty) {
        return None;
    }
    let mut declarators = children(statement).filter(|part| part.kind() == "variable_declarator");
    let binding = declarators.next()?;
    let value = binding.child_by_field_name("value")?;
    (declarators.next().is_none() && response_reference(java, value, aliases)).then_some(binding)
}

fn response_call<'tree>(
    java: &Java<'tree>,
    statement: Node<'tree>,
    aliases: &[Node<'tree>],
) -> Option<Node<'tree>> {
    if statement.kind() != "expression_statement" {
        return None;
    }
    let call = children(statement).find(|node| node.kind() == "method_invocation")?;
    response_reference(java, call.child_by_field_name("object")?, aliases).then_some(call)
}

fn response_reference<'tree>(
    java: &Java<'tree>,
    reference: Node<'tree>,
    aliases: &[Node<'tree>],
) -> bool {
    let Some(reference) = unparenthesized(reference).filter(|node| node.kind() == "identifier")
    else {
        return false;
    };
    let name = java.text(reference);
    aliases.iter().any(|alias| {
        alias
            .child_by_field_name("name")
            .map_or_else(|| java.text(*alias), |name| java.text(name))
            == name
    }) && bindings::visible_value(java, reference, name)
        .is_some_and(|(binding, _)| aliases.contains(&binding))
}

fn mentions_response<'tree>(
    java: &Java<'tree>,
    node: Node<'tree>,
    aliases: &[Node<'tree>],
) -> bool {
    descendants(node)
        .filter(|part| part.kind() == "identifier")
        .any(|part| response_reference(java, part, aliases))
}

fn unparenthesized(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "parenthesized_expression" {
        node = children(node).find(|part| !part.is_extra())?;
    }
    Some(node)
}
