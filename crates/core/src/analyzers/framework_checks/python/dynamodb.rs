use autoreview_dataflow::lower::python::CallModel;
use tree_sitter::Node;

use super::arguments::{argument_at, plain_string, Argument};
use super::boto3::{factory, Factory};
use super::{children, text, unparenthesized, PythonBindings};

enum Value {
    Session,
    Client,
    Resource,
    Table,
    Attribute,
}

pub(super) fn member_call<'tree>(
    file: &PythonBindings<'_, 'tree>,
    callee: Node<'tree>,
) -> Option<String> {
    let callee = unparenthesized(callee);
    let method = text(callee.child_by_field_name("attribute")?, file.source);
    let predicate = matches!(
        method,
        "eq" | "ne"
            | "lt"
            | "lte"
            | "gt"
            | "gte"
            | "begins_with"
            | "between"
            | "contains"
            | "is_in"
            | "attribute_type"
            | "exists"
            | "not_exists"
            | "size"
    );
    if !matches!(method, "scan" | "query") && !predicate {
        return None;
    }
    let receiver = callee.child_by_field_name("object")?;
    match value_origin(file, receiver, 8)? {
        Value::Client | Value::Table if matches!(method, "query" | "scan") => {
            Some(format!("boto3.dynamodb.{method}"))
        }
        Value::Attribute if predicate => Some(format!("boto3.dynamodb.condition.{method}")),
        _ => None,
    }
}

fn value_origin<'tree>(
    file: &PythonBindings<'_, 'tree>,
    value: Node<'tree>,
    remaining: u8,
) -> Option<Value> {
    let mut call = unparenthesized(value);
    while call.kind() == "identifier" {
        let (initializer, declaration) = file.bindings.value_with_module_scope(call)?;
        if declaration.kind() != "assignment" {
            return None;
        }
        call = initializer;
    }
    if call.kind() != "call" || remaining == 0 {
        return None;
    }
    let callee = unparenthesized(call.child_by_field_name("function")?);
    if let Some(factory) = factory(&file.bindings, callee, file.source) {
        return match factory {
            Factory::Client => service(file, call, true),
            Factory::Resource => service(file, call, false),
            Factory::Session => Some(Value::Session),
        };
    }
    if let Some(target) = file.bindings.resolve(callee) {
        return match target.name.as_str() {
            "boto3.dynamodb.conditions.Attr" | "boto3.dynamodb.conditions.Key" => {
                Some(Value::Attribute)
            }
            _ => None,
        };
    }
    let method = text(callee.child_by_field_name("attribute")?, file.source);
    let receiver = callee.child_by_field_name("object")?;
    match (value_origin(file, receiver, remaining - 1)?, method) {
        (Value::Session, "client" | "resource") => service(file, call, method == "client"),
        (Value::Resource, "Table") => Some(Value::Table),
        (Value::Attribute, "size") => Some(Value::Attribute),
        _ => None,
    }
}

fn service(file: &PythonBindings<'_, '_>, call: Node<'_>, client: bool) -> Option<Value> {
    let Argument::Value(name) = argument_at(call, 0, "service_name", file.source)? else {
        return None;
    };
    (plain_string(name, file.source) == Some("dynamodb")).then_some(if client {
        Value::Client
    } else {
        Value::Resource
    })
}

pub(super) fn model_call<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    target: &str,
    event_name: Option<&str>,
) -> CallModel {
    let legacy_filter = match target {
        "boto3.dynamodb.query" => &["QueryFilter", "KeyConditions"][..],
        "boto3.dynamodb.scan" => &["ScanFilter"][..],
        _ => &[],
    };
    let predicate = target.starts_with("boto3.dynamodb.condition.");
    if legacy_filter.is_empty() && !predicate {
        return CallModel::default();
    }
    let bound_arguments = call
        .child_by_field_name("arguments")
        .into_iter()
        .flat_map(children)
        .filter(|argument| !argument.is_extra())
        .enumerate()
        .filter_map(|(index, argument)| {
            if !legacy_filter.is_empty() {
                let name = argument.child_by_field_name("name")?;
                if !legacy_filter.contains(&text(name, file.source)) {
                    return None;
                }
                let mapping = argument.child_by_field_name("value")?;
                return fixed_filter(file, mapping, call.end_byte()).then_some(index);
            }
            let operand = if argument.kind() == "keyword_argument" {
                argument.child_by_field_name("value")?
            } else {
                argument
            };
            event_name
                .is_some_and(|name| event_data(file, operand, name))
                .then_some(index)
        })
        .collect();
    CallModel {
        bound_arguments,
        result_from_receiver_and_unbound: predicate,
        ..CallModel::default()
    }
}

fn event_data<'tree>(
    file: &PythonBindings<'_, 'tree>,
    operand: Node<'tree>,
    event_name: &str,
) -> bool {
    let mut node = unparenthesized(operand);
    loop {
        let next = match node.kind() {
            "identifier" => {
                if text(node, file.source) == event_name
                    && file.bindings.is_unchanged_parameter(node)
                {
                    return true;
                }
                file.bindings.value(node).map(|(value, _)| value)
            }
            "attribute" => node.child_by_field_name("object"),
            "subscript" => node.child_by_field_name("value"),
            _ => None,
        };
        let Some(next) = next else { return false };
        node = unparenthesized(next);
    }
}

fn fixed_filter<'tree>(
    file: &PythonBindings<'_, 'tree>,
    filter: Node<'tree>,
    until: usize,
) -> bool {
    let Some(mapping) = file.bindings.private_dictionary(filter, until) else {
        return false;
    };
    children(mapping)
        .filter(|part| !part.is_extra())
        .all(|entry| {
            entry
                .child_by_field_name("key")
                .and_then(|key| plain_string(key, file.source))
                .is_some()
                && entry
                    .child_by_field_name("value")
                    .is_some_and(|condition| fixed_condition(file, condition, until))
        })
}

fn fixed_condition<'tree>(
    file: &PythonBindings<'_, 'tree>,
    condition: Node<'tree>,
    until: usize,
) -> bool {
    let Some(mapping) = file.bindings.private_dictionary(condition, until) else {
        return false;
    };
    let mut operator = false;
    for entry in children(mapping).filter(|part| !part.is_extra()) {
        let key = entry
            .child_by_field_name("key")
            .and_then(|key| plain_string(key, file.source));
        match key {
            Some("AttributeValueList") => {}
            Some("ComparisonOperator") if !operator => {
                let value = entry
                    .child_by_field_name("value")
                    .and_then(|value| plain_string(value, file.source));
                if !matches!(
                    value,
                    Some(
                        "EQ" | "NE"
                            | "IN"
                            | "LE"
                            | "LT"
                            | "GE"
                            | "GT"
                            | "BETWEEN"
                            | "NOT_NULL"
                            | "NULL"
                            | "CONTAINS"
                            | "NOT_CONTAINS"
                            | "BEGINS_WITH"
                    )
                ) {
                    return false;
                }
                operator = true;
            }
            _ => return false,
        }
    }
    operator
}
