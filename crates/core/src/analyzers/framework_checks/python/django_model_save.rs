use std::collections::HashSet;

use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::django_orm::direct_model_base;
use super::{
    children, descendants, location, single_statement_expression, text, unparenthesized,
    PythonBindings, Rule,
};

pub(super) const RULE: Rule = Rule {
    id: "django-model-save-override-does-not-persist",
    category: "correctness",
    subcategories: &["correctness.database"],
    title: "Django Model.save override prepares fields without persisting them",
    message: "If this override should save changes, call the parent save method with the caller's arguments after preparing the fields.",
    reference: "https://docs.djangoproject.com/en/5.2/topics/db/models/#overriding-predefined-model-methods",
};

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    class: Node<'tree>,
) -> Option<AgentFinding> {
    if class.has_error()
        || class
            .parent()
            .is_some_and(|parent| parent.kind() == "decorated_definition")
    {
        return None;
    }
    let base = direct_model_base(file, class)?;
    if file
        .bindings
        .has_alias_member_write(class.child_by_field_name("name")?)
    {
        return None;
    }
    let body = class.child_by_field_name("body")?;
    let mut seen = HashSet::new();
    let mut fields = HashSet::new();
    let mut save = None;
    for statement in children(body).filter(|statement| !statement.is_extra()) {
        let node = match statement.kind() {
            "expression_statement" => single_statement_expression(statement)?,
            "decorated_definition" => statement.child_by_field_name("definition")?,
            _ => statement,
        };
        let (name, value) = match node.kind() {
            "function_definition" | "class_definition" => (node.child_by_field_name("name")?, None),
            "assignment" => (
                node.child_by_field_name("left")?,
                node.child_by_field_name("right"),
            ),
            "pass_statement" => continue,
            "string" if !descendants(node).any(|part| part.kind() == "interpolation") => continue,
            _ => return None,
        };
        if name.kind() != "identifier"
            || value.is_some_and(|rhs| matches!(rhs.kind(), "assignment" | "augmented_assignment"))
        {
            return None;
        }
        let name = text(name, file.source);
        if !seen.insert(name) || matches!(name, "__setattr__" | "__getattribute__" | "__getattr__")
        {
            return None;
        }
        if name == "save" {
            if statement != node || node.kind() != "function_definition" {
                return None;
            }
            save = Some(node);
        } else if value.is_some_and(|value| scalar_field(file, value)) {
            fields.insert(name);
        }
    }
    let save = save?;
    if save
        .children(&mut save.walk())
        .any(|token| token.kind() == "async")
    {
        return None;
    }
    let parameter = children(save.child_by_field_name("parameters")?)
        .find(|part| !part.is_extra() && part.kind() != "positional_separator")?;
    if parameter.kind() != "identifier" {
        return None;
    }
    let mut scope = SavePreparation {
        file,
        receiver: text(parameter, file.source),
        fields,
        assignment: None,
    };
    if !scope.block(save.child_by_field_name("body")?, 8) {
        return None;
    }
    Some(RULE.finding(
        location(file.path, save, file.source),
        vec![
            location(file.path, scope.assignment?, file.source),
            location(file.path, base, file.source),
        ],
    ))
}

fn scalar_field<'tree>(file: &PythonBindings<'_, 'tree>, node: Node<'tree>) -> bool {
    if node.kind() != "call" {
        return false;
    }
    node.child_by_field_name("function")
        .and_then(|callee| file.resolve(callee))
        .is_some_and(|target| {
            target.starts_with("django.db.models.")
                && target.rsplit('.').next().is_some_and(|class| {
                    matches!(
                        class,
                        "BooleanField"
                            | "CharField"
                            | "EmailField"
                            | "IntegerField"
                            | "PositiveIntegerField"
                            | "SlugField"
                            | "TextField"
                            | "URLField"
                    )
                })
        })
}

struct SavePreparation<'a, 'file, 'tree> {
    file: &'a PythonBindings<'file, 'tree>,
    receiver: &'file str,
    fields: HashSet<&'file str>,
    assignment: Option<Node<'tree>>,
}

impl<'tree> SavePreparation<'_, '_, 'tree> {
    fn block(&mut self, block: Node<'tree>, depth: usize) -> bool {
        depth > 0
            && children(block)
                .filter(|node| !node.is_extra())
                .all(|statement| match statement.kind() {
                    "pass_statement" => true,
                    "expression_statement" => single_statement_expression(statement)
                        .is_some_and(|node| self.expression(node)),
                    "if_statement" => self.preparation_branch(statement, depth - 1),
                    _ => false,
                })
    }

    fn preparation_branch(&mut self, statement: Node<'tree>, depth: usize) -> bool {
        let (Some(condition), Some(body)) = (
            statement.child_by_field_name("condition"),
            statement.child_by_field_name("consequence"),
        ) else {
            return false;
        };
        let condition = unparenthesized(condition);
        let operand = if condition.kind() == "not_operator" {
            condition
                .child_by_field_name("argument")
                .map(unparenthesized)
        } else {
            Some(condition)
        };
        operand.is_some_and(|node| self.declared_field(node))
            && self.block(body, depth)
            && statement.child_by_field_name("alternative").is_none()
    }

    fn expression(&mut self, node: Node<'tree>) -> bool {
        if node.kind() == "assignment" {
            if !node
                .child_by_field_name("left")
                .is_some_and(|left| self.declared_field(left))
                || !node
                    .child_by_field_name("right")
                    .is_some_and(|right| self.pure_value(right))
            {
                return false;
            }
            self.assignment.get_or_insert(node);
            return true;
        }
        node.kind() == "string" && !descendants(node).any(|part| part.kind() == "interpolation")
    }

    fn pure_value(&self, value: Node<'tree>) -> bool {
        let value = unparenthesized(value);
        match value.kind() {
            "none" | "true" | "false" | "integer" | "float" => true,
            "string" => !descendants(value).any(|part| part.kind() == "interpolation"),
            "call" => self.slugify(value),
            _ => self.declared_field(value),
        }
    }

    fn slugify(&self, call: Node<'tree>) -> bool {
        if !call
            .child_by_field_name("function")
            .and_then(|callee| self.file.resolve(callee))
            .is_some_and(|target| {
                matches!(
                    target.as_str(),
                    "django.utils.text.slugify" | "django.template.defaultfilters.slugify"
                )
            })
        {
            return false;
        }
        call.child_by_field_name("arguments")
            .is_some_and(|arguments| {
                let mut args = children(arguments).filter(|node| !node.is_extra());
                args.next()
                    .is_some_and(|arg| self.declared_field(unparenthesized(arg)))
                    && args.next().is_none()
            })
    }

    fn declared_field(&self, node: Node<'tree>) -> bool {
        node.kind() == "attribute"
            && node.child_by_field_name("object").is_some_and(|object| {
                object.kind() == "identifier" && text(object, self.file.source) == self.receiver
            })
            && node
                .child_by_field_name("attribute")
                .is_some_and(|field| self.fields.contains(text(field, self.file.source)))
    }
}
