use autoreview_dataflow::lower::python::StatementEffect;
use tree_sitter::Node;

use super::super::arguments::{plain_string, static_value};
use super::super::{flask, objects, unparenthesized, PythonBindings};
use super::{redirect_status, Framework, Response};

enum Field {
    Location,
    Status,
    OtherHeader,
}

pub(super) fn apply<'tree>(
    file: &PythonBindings<'_, 'tree>,
    constructor: Node<'tree>,
    value: Node<'tree>,
    returned: Node<'tree>,
    framework: Framework,
    response: &mut Response<'tree>,
) -> Option<Vec<StatementEffect<'tree>>> {
    objects::field_writes(file, constructor, value, returned, |left, right| {
        let (field, receiver) = written_field(file, left, framework)?;
        match field {
            Field::Location => response.location = Some(right),
            Field::Status => {
                response.redirects = redirect_status(file, right).flatten().unwrap_or(true);
            }
            Field::OtherHeader => {}
        }
        Some(receiver)
    })
}

fn written_field<'tree>(
    file: &PythonBindings<'_, 'tree>,
    left: Node<'tree>,
    framework: Framework,
) -> Option<(Field, Node<'tree>)> {
    if let Some((field, receiver)) = flask::member(file, left) {
        return match field {
            "location" if framework == Framework::Flask => Some((Field::Location, receiver)),
            "status_code" => Some((Field::Status, receiver)),
            "status" if framework == Framework::Flask => Some((Field::Status, receiver)),
            _ => None,
        };
    }
    if left.kind() != "subscript" {
        return None;
    }
    let mut walk = left.walk();
    let mut keys = left.children_by_field_name("subscript", &mut walk);
    let key = plain_string(static_value(&file.bindings, keys.next()?).0, file.source)?;
    if keys.next().is_some() {
        return None;
    }
    let object = unparenthesized(left.child_by_field_name("value")?);
    let receiver = match flask::member(file, object) {
        Some(("headers", receiver)) => receiver,
        None if framework == Framework::Django => object,
        _ => return None,
    };
    let field = if key.eq_ignore_ascii_case("Location") {
        Field::Location
    } else {
        Field::OtherHeader
    };
    Some((field, receiver))
}
