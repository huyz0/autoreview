use std::collections::BTreeMap;

use autoreview_schema::{
    artifact_config::{ArtifactChecksConfig, DjangoDecimalMoneyScope},
    AgentFinding,
};
use globset::{GlobBuilder, GlobSetBuilder};
use tree_sitter::Node;

use super::arguments::{call_arguments, literal_has_content, plain_string, static_value, Keywords};
use super::django_orm::django_model_type;
use super::{
    children, descendants, location, single_statement_expression, text, unparenthesized,
    PythonBindings, Rule,
};

pub(super) const BLANK_UNIQUE_CHAR_FIELD: Rule = Rule {
    id: "django-blank-unique-charfield-needs-null",
    category: "correctness",
    subcategories: &["correctness.database"],
    title: "Blank unique Django CharField can collide on empty strings",
    message: "A blank value can be stored as an empty string and collide with another blank value under the unique constraint. If multiple blank entries are valid, use null=True on backends that distinguish NULL from an empty string, or require a non-blank value.",
    reference: "https://docs.djangoproject.com/en/6.0/ref/models/fields/#null",
};

pub(super) const BLANK_UNIQUE_TEXT_FIELD: Rule = Rule {
    id: "django-blank-unique-textfield-needs-null",
    title: "Blank unique Django TextField can collide on empty strings",
    ..BLANK_UNIQUE_CHAR_FIELD
};

pub(super) const REDUNDANT_STRING_NULL: Rule = Rule {
    id: "django-string-field-redundant-null",
    title: "Django string field allows redundant NULL values",
    message: "Use the project's empty-string convention for missing text unless the field needs NULL to preserve unique blank values.",
    ..BLANK_UNIQUE_CHAR_FIELD
};

pub(super) const NON_TEXT_BLANK_NEEDS_NULL: Rule = Rule {
    id: "django-nontext-blank-field-needs-null",
    title: "Blank Django non-text field has no nullable storage",
    message: "Use null=True when a blank value should be stored as NULL under the project's model policy.",
    ..BLANK_UNIQUE_CHAR_FIELD
};

pub(super) const DECIMAL_MONEY_FIELD: Rule = Rule {
    id: "django-money-field-requires-decimal",
    title: "Django money field is stored as a binary floating-point value",
    message: "Use DecimalField with precision and scale chosen for the money values this model stores.",
    reference: "https://docs.djangoproject.com/en/6.0/ref/models/fields/#decimalfield",
    ..BLANK_UNIQUE_CHAR_FIELD
};

pub(super) fn policy_setting(id: &str) -> Option<&'static str> {
    match id {
        id if id == NON_TEXT_BLANK_NEEDS_NULL.id => {
            Some("artifactChecks.djangoNullableNontextBlankFields")
        }
        id if id == REDUNDANT_STRING_NULL.id => Some("artifactChecks.djangoStringFieldNullPolicy"),
        id if id == DECIMAL_MONEY_FIELD.id => Some("artifactChecks.djangoDecimalMoneyFields"),
        id if id == BLANK_UNIQUE_TEXT_FIELD.id => {
            Some("artifactChecks.djangoNullableBlankUniqueTextFields")
        }
        _ => None,
    }
}

pub(super) struct Member<'tree> {
    pub(super) definition: Node<'tree>,
    pub(super) value: Option<Node<'tree>>,
}

pub(super) fn money_fields_for_path<'a>(
    path: &str,
    scopes: &'a [DjangoDecimalMoneyScope],
) -> Vec<&'a BTreeMap<String, Vec<String>>> {
    scopes
        .iter()
        .filter_map(|scope| {
            let mut globs = GlobSetBuilder::new();
            for pattern in &scope.paths {
                globs.add(GlobBuilder::new(pattern).literal_separator(true).build().ok()?);
            }
            globs.build().ok()?.is_match(path).then_some(&scope.models)
        })
        .collect()
}

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    class: Node<'tree>,
    config: &ArtifactChecksConfig,
    money_fields: &[&BTreeMap<String, Vec<String>>],
) -> Vec<AgentFinding> {
    let Some((members, base, hooks)) = model_members(file, class) else {
        return Vec::new();
    };
    if !persisted_model(file, &members, false) {
        return Vec::new();
    }
    let class_name = class
        .child_by_field_name("name")
        .map(|name| text(name, file.source))
        .unwrap_or_default();
    let mut findings = Vec::new();
    for (name, member) in members {
        let Some((call, field)) = field_constructor(file, &member) else {
            continue;
        };
        if field == "FloatField"
            && money_fields.iter().any(|models| {
                models
                    .get(class_name)
                    .is_some_and(|fields| fields.iter().any(|field| field == name))
            })
            && call_arguments(file.source, call).is_some()
        {
            findings.push(DECIMAL_MONEY_FIELD.finding(
                location(file.path, member.definition, file.source),
                vec![location(file.path, base, file.source)],
            ));
        }
        if let Some(finding) = field_policy(file, base, &member, call, &field, config) {
            if !hooks.iter().any(|hook| might_normalize(file, *hook, name)) {
                findings.push(finding);
            }
        }
    }
    findings
}

fn model_members<'source, 'tree>(
    file: &PythonBindings<'source, 'tree>,
    class: Node<'tree>,
) -> Option<(
    BTreeMap<&'source str, Member<'tree>>,
    Node<'tree>,
    Vec<Node<'tree>>,
)> {
    let members = stable_members(file, class)?;
    let mut hooks = field_hooks(&members);
    let mut owner = class;
    while let Some(bases) = owner.child_by_field_name("superclasses") {
        let mut bases = children(bases).filter(|node| !node.is_extra());
        let base = bases.next()?;
        if bases.next().is_some() || file.bindings.has_alias_member_write(base) {
            return None;
        }
        let (resolved, _) = static_value(&file.bindings, base);
        if file.bindings.has_alias_member_write(resolved) {
            return None;
        }
        if django_model_type(file, resolved) {
            return Some((members, base, hooks));
        }
        let parent = file.bindings.class_definition(resolved)?;
        if parent.start_byte() >= owner.start_byte() {
            return None;
        }
        let parent_members = stable_members(file, parent)?;
        if !persisted_model(file, &parent_members, true) {
            return None;
        }
        hooks.extend(field_hooks(&parent_members));
        owner = parent;
    }
    None
}

pub(super) fn stable_members<'source, 'tree>(
    file: &PythonBindings<'source, 'tree>,
    class: Node<'tree>,
) -> Option<BTreeMap<&'source str, Member<'tree>>> {
    let module = class.parent().filter(|node| node.kind() == "module")?;
    let name = class.child_by_field_name("name")?;
    if class.has_error()
        || file
            .bindings
            .exported_class(module, text(name, file.source))
            != Some(class)
        || file.bindings.has_alias_member_write(name)
        || module_mutation(file, module, class)
    {
        return None;
    }
    class_members(file, class)
}

pub(super) fn class_members<'source, 'tree>(
    file: &PythonBindings<'source, 'tree>,
    class: Node<'tree>,
) -> Option<BTreeMap<&'source str, Member<'tree>>> {
    let body = class.child_by_field_name("body")?;
    let mut members = BTreeMap::new();
    for statement in children(body).filter(|node| !node.is_extra()) {
        let node = match statement.kind() {
            "expression_statement" => single_statement_expression(statement)?,
            _ => statement,
        };
        let (name, value) = match node.kind() {
            "function_definition" | "class_definition" => (node.child_by_field_name("name")?, None),
            "assignment" => (
                node.child_by_field_name("left")?,
                node.child_by_field_name("right"),
            ),
            "pass_statement" => continue,
            "string" if literal_has_content(node, file.source).is_some() => continue,
            _ => return None,
        };
        if name.kind() != "identifier"
            || value.is_some_and(|rhs| matches!(rhs.kind(), "assignment" | "augmented_assignment"))
        {
            return None;
        }
        // An annotation alone leaves any earlier value in the class namespace.
        if node.kind() == "assignment" && value.is_none() {
            continue;
        }
        members.insert(
            text(name, file.source),
            Member {
                definition: node,
                value,
            },
        );
    }
    Some(members)
}

fn field_hooks<'tree>(members: &BTreeMap<&str, Member<'tree>>) -> Vec<Node<'tree>> {
    [
        "clean",
        "clean_fields",
        "save",
        "save_base",
        "__init__",
        "__setattr__",
    ]
    .into_iter()
    .filter_map(|hook| members.get(hook).map(|member| member.definition))
    .collect()
}

fn might_normalize(file: &PythonBindings<'_, '_>, hook: Node<'_>, candidate: &str) -> bool {
    let Some(parameters) = hook.child_by_field_name("parameters") else {
        return true;
    };
    let Some(receiver) = children(parameters).find(|part| !part.is_extra()) else {
        return true;
    };
    let Some(body) = hook.child_by_field_name("body") else {
        return true;
    };
    if receiver.kind() != "identifier" {
        return true;
    }
    let name = text(receiver, file.source);
    descendants(body).any(|node| {
        if node.kind() != "identifier" || text(node, file.source) != name {
            return false;
        }
        let Some(member) = node.parent().filter(|parent| {
            parent.kind() == "attribute" && parent.child_by_field_name("object") == Some(node)
        }) else {
            return true;
        };
        let attribute = member
            .child_by_field_name("attribute")
            .map(|value| text(value, file.source));
        attribute.is_none_or(|attribute| attribute == candidate || attribute.starts_with("__"))
            || member.parent().is_some_and(|parent| {
                parent.kind() == "call" && parent.child_by_field_name("function") == Some(member)
            })
    })
}

pub(super) fn persisted_model<'source, 'tree>(
    file: &PythonBindings<'source, 'tree>,
    members: &BTreeMap<&'source str, Member<'tree>>,
    allow_abstract: bool,
) -> bool {
    let Some(meta) = members.get("Meta") else {
        return true;
    };
    if meta.definition.kind() != "class_definition"
        || meta
            .definition
            .child_by_field_name("superclasses")
            .is_some()
    {
        return false;
    }
    let Some(options) = class_members(file, meta.definition) else {
        return false;
    };
    if options.get("required_db_vendor").is_some_and(|member| {
        member
            .value
            .and_then(|node| plain_string(node, file.source))
            == Some("oracle")
    }) {
        return false;
    }
    [
        ("abstract", "false"),
        ("proxy", "false"),
        ("managed", "true"),
    ]
    .into_iter()
    .all(|(name, expected)| {
        options.get(name).is_none_or(|member| {
            member.value.is_some_and(|value| {
                let kind = unparenthesized(value).kind();
                kind == expected || (allow_abstract && name == "abstract" && kind == "true")
            })
        })
    })
}

fn module_mutation<'tree>(
    file: &PythonBindings<'_, 'tree>,
    module: Node<'tree>,
    model: Node<'tree>,
) -> bool {
    children(module)
        .filter(|node| node.kind() == "expression_statement")
        .filter_map(single_statement_expression)
        .any(|statement| {
            let target = match statement.kind() {
                "assignment" => statement
                    .child_by_field_name("left")
                    .filter(|target| matches!(target.kind(), "attribute" | "subscript")),
                "call" => statement
                    .child_by_field_name("function")
                    .and_then(|callee| {
                        let name = text(callee, file.source);
                        if !matches!(
                            name,
                            "setattr" | "delattr" | "builtins.setattr" | "builtins.delattr"
                        ) {
                            return None;
                        }
                        children(statement.child_by_field_name("arguments")?)
                            .find(|node| !node.is_extra())
                    }),
                _ => None,
            };
            let Some(mut target) = target.map(unparenthesized) else {
                return false;
            };
            while let Some(inner) = match target.kind() {
                "call" => target.child_by_field_name("function"),
                "attribute" => target.child_by_field_name("object"),
                "subscript" => target.child_by_field_name("value"),
                _ => None,
            } {
                target = unparenthesized(inner);
            }
            let (target, _) = static_value(&file.bindings, target);
            file.bindings.class_definition(target) == Some(model)
                || file.resolve(target).is_some_and(|name| {
                    matches!(
                        name.as_str(),
                        "django" | "django.db" | "django.db.models" | "django.db.models.fields"
                    )
                })
        })
}

fn field_constructor<'tree>(
    file: &PythonBindings<'_, 'tree>,
    member: &Member<'tree>,
) -> Option<(Node<'tree>, String)> {
    let call = unparenthesized(member.value?);
    if call.kind() != "call" {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    let (resolved, _) = static_value(&file.bindings, function);
    if file.bindings.has_alias_member_write(function)
        || file.bindings.has_alias_member_write(resolved)
    {
        return None;
    }
    let name = file.resolve(resolved)?;
    let field = name
        .strip_prefix("django.db.models.fields.")
        .or_else(|| name.strip_prefix("django.db.models."))?;
    Some((call, field.to_owned()))
}

fn field_policy<'tree>(
    file: &PythonBindings<'_, 'tree>,
    base: Node<'tree>,
    member: &Member<'tree>,
    call: Node<'tree>,
    field: &str,
    config: &ArtifactChecksConfig,
) -> Option<AgentFinding> {
    let (positionals, options) = call_arguments(file.source, call)?;
    let positional = positionals.len();
    if positional > 2
        || (positional > 0 && options.contains_key("verbose_name"))
        || (positional > 1 && options.contains_key("name"))
    {
        return None;
    }
    let location_for = |node| location(file.path, node, file.source);
    let anchor = location_for(member.definition);
    let option = |key| {
        options.get(key).map_or(Some(false), |node| {
            match static_value(&file.bindings, *node).0.kind() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            }
        })
    };
    if option("primary_key") != Some(false) {
        return None;
    }
    match field {
        "CharField" | "TextField" => {
            let rule = if field == "CharField" {
                Some(&BLANK_UNIQUE_CHAR_FIELD)
            } else {
                config
                    .django_nullable_blank_unique_text_fields
                    .then_some(&BLANK_UNIQUE_TEXT_FIELD)
            };
            if option("unique") == Some(true) && option("blank") == Some(true) {
                return unique_blank_field(file, base, anchor, rule?, &options);
            }
            (config.django_string_field_null_policy
                && option("null") == Some(true)
                && (option("unique") == Some(false) || option("blank") == Some(false)))
            .then(|| {
                REDUNDANT_STRING_NULL.finding(
                    anchor,
                    vec![location_for(base), location_for(options["null"])],
                )
            })
        }
        "BigIntegerField"
        | "BooleanField"
        | "DateField"
        | "DateTimeField"
        | "DecimalField"
        | "DurationField"
        | "FloatField"
        | "IntegerField"
        | "PositiveBigIntegerField"
        | "PositiveIntegerField"
        | "PositiveSmallIntegerField"
        | "SmallIntegerField"
        | "TimeField"
            if config.django_nullable_nontext_blank_fields
                && option("blank") == Some(true)
                && option("null") == Some(false)
                && ![
                    "default",
                    "db_default",
                    "auto_now",
                    "auto_now_add",
                    "min_value",
                    "max_value",
                ]
                .into_iter()
                .any(|key| options.contains_key(key)) =>
        {
            Some(NON_TEXT_BLANK_NEEDS_NULL.finding(
                anchor,
                vec![location_for(base), location_for(options["blank"])],
            ))
        }
        _ => None,
    }
}

fn unique_blank_field<'tree>(
    file: &PythonBindings<'_, 'tree>,
    base: Node<'tree>,
    anchor: autoreview_schema::Location,
    rule: &Rule,
    options: &Keywords<'_, 'tree>,
) -> Option<AgentFinding> {
    let unique = *options.get("unique")?;
    let blank = *options.get("blank")?;
    let literal_kind = |node| static_value(&file.bindings, node).0.kind();
    if options
        .get("null")
        .is_some_and(|node| literal_kind(*node) != "false")
        || ["default", "db_default"].into_iter().any(|key| {
            options.get(key).is_some_and(|node| {
                literal_has_content(static_value(&file.bindings, *node).0, file.source).is_none()
            })
        })
    {
        return None;
    }
    let mut related = vec![
        location(file.path, base, file.source),
        location(file.path, unique, file.source),
        location(file.path, blank, file.source),
    ];
    if let Some(null) = options.get("null") {
        related.push(location(file.path, *null, file.source));
    }
    Some(rule.finding(anchor, related))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn checks_final_blank_unique_charfields_on_proven_django_models() {
        let source = r#"from django.db import models as orm
from django.db.models.base import Model as DjangoModel
from django.db.models.fields import CharField as Field
from project import options

class Record(DjangoModel):
    username = orm.CharField(max_length=40, unique=True, blank=True) # expected
    handle: Field = Field("Handle", max_length=40, unique=True, blank=True, null=False) # expected
    literal_default = Field(max_length=40, unique=True, blank=True, default="default") # expected
    empty_default = Field(max_length=40, unique=True, blank=True, default="") # expected
    nullable = Field(max_length=40, unique=True, blank=True, null=True)
    required = Field(max_length=40, unique=True, blank=False)
    not_unique = Field(max_length=40, unique=False, blank=True)
    dynamic = Field(max_length=40, unique=True, blank=True, null=options.allow_null)
    computed_default = Field(max_length=40, unique=True, blank=True, default=options.make_default)
    splat = Field(max_length=40, unique=True, blank=True, **options.flags)
    primary = Field(max_length=40, unique=True, blank=True, primary_key=True)
    hidden = Field(max_length=40, unique=True, blank=True, editable=False) # expected
    description = orm.TextField(unique=True, blank=True)
    overridden = Field(max_length=40, unique=True, blank=True)
    overridden = orm.TextField(unique=True, blank=True)
    annotated = Field(max_length=40, unique=True, blank=True) # expected
    annotated: Field

class AbstractRecord(orm.Model):
    abstract_field = Field(max_length=40, unique=True, blank=True)
    class Meta:
        abstract = True

class ConcreteRecord(AbstractRecord):
    alias = Field(max_length=40, unique=True, blank=True) # expected

RootModel = orm.Model
BoundField = orm.CharField
class AliasedRecord(RootModel):
    value = BoundField(max_length=40, unique=True, blank=True) # expected

class Normalizes(orm.Model):
    value = Field(max_length=40, unique=True, blank=True)
    untouched = Field(max_length=40, unique=True, blank=True) # expected
    def clean(self):
        self.value = self.value or "generated"

class LoggingOnly(orm.Model):
    value = Field(max_length=40, unique=True, blank=True) # expected
    def save(self, *args, **kwargs):
        print("saving record")
        return super().save(*args, **kwargs)

class ExternallyManaged(orm.Model):
    value = Field(max_length=40, unique=True, blank=True)
    class Meta:
        managed = False

class OracleOnly(orm.Model):
    value = Field(max_length=40, unique=True, blank=True)
    class Meta:
        required_db_vendor = "oracle"

class UnknownBase(options.Model):
    value = Field(max_length=40, unique=True, blank=True)

class Plain:
    value = Field(max_length=40, unique=True, blank=True)

class Patched(orm.Model):
    value = Field(max_length=40, unique=True, blank=True)
Patched.value = Field(max_length=40, unique=True, blank=True, null=True)

class Reconfigured(orm.Model):
    value = Field(max_length=40, unique=True, blank=True)
Reconfigured._meta.get_field("value").null = True
"#;
        let shadow = r#"from django.db.models import Model, CharField
from project import options

CharField = options.OtherField

class Record(Model):
    value = CharField(max_length=40, unique=True, blank=True)
"#;
        let patched = r#"from django.db import models as orm
from project import options

models_alias = orm
setattr(models_alias, "CharField", options.OtherField)

class Record(orm.Model):
    value = orm.CharField(max_length=40, unique=True, blank=True)
"#;
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("models.py"), source).unwrap();
        std::fs::write(directory.path().join("shadowed.py"), shadow).unwrap();
        std::fs::write(directory.path().join("patched.py"), patched).unwrap();
        let mut actual = run_framework_checks(
            directory.path(),
            &[
                "models.py".to_owned(),
                "shadowed.py".to_owned(),
                "patched.py".to_owned(),
            ],
        )
        .into_iter()
        .filter(|finding| finding.source.rule_id.as_deref() == Some(BLANK_UNIQUE_CHAR_FIELD.id))
        .map(|finding| (finding.location.path, finding.location.range.start_line))
        .collect::<Vec<_>>();
        actual.sort_unstable();
        let expected = source
            .lines()
            .enumerate()
            .filter(|(_, line)| line.ends_with("# expected"))
            .map(|(index, _)| ("models.py".to_owned(), index as u32 + 1))
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
    }
}
