use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::Rule;
use super::{annotations, bindings, children, class_members, jdk, Hierarchy, Java};

const REQUEST_MAPPING: &str = "org.springframework.web.bind.annotation.RequestMapping";
const CONTROLLER: &str = "org.springframework.stereotype.Controller";
const REST_CONTROLLER: &str = "org.springframework.web.bind.annotation.RestController";
const JDBC_TEMPLATE: &str = "org.springframework.jdbc.core.JdbcTemplate";

pub(in crate::analyzers::framework_checks) const RULE: Rule = Rule {
    id: "java-spring-unrestricted-mutating-request-mapping",
    category: "security",
    subcategories: &["web.csrf"],
    title: "Spring request mapping with a direct database write leaves HTTP methods unrestricted",
    message: "Restrict this state-changing handler to the intended HTTP method and apply the application's request protection to it.",
    reference: "https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-controller/ann-requestmapping.html",
};

pub(super) fn findings<'tree>(java: &Java<'tree>, types: &Hierarchy) -> Vec<AgentFinding> {
    children(java.root)
        .filter(|class| {
            class.kind() == "class_declaration" && direct_controller(java, types, *class)
        })
        .flat_map(class_members)
        .filter(|method| method.kind() == "method_declaration")
        .filter_map(|method| {
            let mut annotations = annotations(method);
            let mapping = annotations.next()?;
            if annotations.next().is_some() || !unrestricted_mapping(java, types, mapping) {
                return None;
            }
            let mutation = first_direct_write(java, types, method)?;
            Some(RULE.finding(java.location(mapping), vec![java.location(mutation)]))
        })
        .collect()
}

fn direct_controller<'tree>(java: &Java<'tree>, types: &Hierarchy, class: Node<'tree>) -> bool {
    if class.child_by_field_name("superclass").is_some()
        || class.child_by_field_name("interfaces").is_some()
    {
        return false;
    }
    let mut controller = false;
    let mut mapping = false;
    for annotation in annotations(class) {
        if annotation_is(java, types, annotation, CONTROLLER)
            || annotation_is(java, types, annotation, REST_CONTROLLER)
        {
            if controller {
                return false;
            }
            controller = true;
        } else if !mapping && unrestricted_mapping(java, types, annotation) {
            mapping = true;
        } else {
            return false;
        }
    }
    controller
}

fn annotation_is<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    annotation: Node<'tree>,
    qualified: &str,
) -> bool {
    annotation
        .child_by_field_name("name")
        .is_some_and(|name| jdk::type_name_is(java, types, name, qualified))
}

fn unrestricted_mapping<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    annotation: Node<'tree>,
) -> bool {
    annotation_is(java, types, annotation, REQUEST_MAPPING)
        && annotation
            .child_by_field_name("arguments")
            .into_iter()
            .flat_map(children)
            .all(|argument| {
                argument.kind() != "element_value_pair"
                    || java.field(argument, "key") != Some("method")
                    || argument.child_by_field_name("value").is_some_and(|value| {
                        value.kind() == "element_value_array_initializer"
                            && children(value).all(|part| part.is_extra())
                    })
            })
}

fn first_direct_write<'tree>(
    java: &Java<'tree>,
    types: &Hierarchy,
    method: Node<'tree>,
) -> Option<Node<'tree>> {
    let statement = children(method.child_by_field_name("body")?).find(|part| !part.is_extra())?;
    if !matches!(
        statement.kind(),
        "return_statement" | "expression_statement"
    ) {
        return None;
    }
    let call = children(statement).find(|part| !part.is_extra())?;
    if call.kind() != "method_invocation" {
        return None;
    }
    let name = call.child_by_field_name("name")?;
    if !matches!(java.text(name), "update" | "execute") {
        return None;
    }
    let arguments = call.child_by_field_name("arguments")?;
    let mut values = children(arguments).filter(|part| !part.is_extra());
    let sql = jdk::literal(java, values.next()?)?;
    if java.text(name) == "execute" && values.next().is_some() {
        return None;
    }
    let operation = sql.split_ascii_whitespace().next()?;
    if !["INSERT", "UPDATE", "DELETE"]
        .iter()
        .any(|verb| operation.eq_ignore_ascii_case(verb))
        || values.any(|value| {
            !matches!(
                value.kind(),
                "decimal_integer_literal" | "string_literal" | "true" | "false" | "null_literal"
            )
        })
    {
        return None;
    }
    let receiver = call.child_by_field_name("object")?;
    let (_, ty) = match receiver.kind() {
        "identifier" => bindings::visible_value(java, receiver, java.text(receiver)),
        "field_access"
            if receiver
                .child_by_field_name("object")
                .is_some_and(|owner| owner.kind() == "this") =>
        {
            bindings::declared_field(java, receiver, java.field(receiver, "field")?)
        }
        _ => None,
    }?;
    jdk::type_name_is(java, types, ty, JDBC_TEMPLATE).then_some(name)
}
