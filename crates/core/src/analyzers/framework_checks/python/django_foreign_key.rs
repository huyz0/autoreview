use std::collections::{BTreeMap, HashMap};

use autoreview_schema::Location;
use tree_sitter::Node;

use super::arguments::{call_arguments, plain_string, static_value, Keywords};
use super::bindings::{scopes, Scope};
use super::django_fields::{class_members, persisted_model, stable_members, Member};
use super::django_orm::{direct_model_base, imported_model};
use super::{
    location, single_statement_expression, text, unparenthesized, AgentFinding, PythonBindings,
    Rule,
};

pub(super) const DIRECT_ID: Rule = Rule {
    id: "django-read-foreign-key-id-directly",
    category: "performance",
    subcategories: &["performance.database"],
    title: "Django foreign key lookup loads an object to read its ID",
    message: "Reading this related object's id can trigger another database query. When only the ID is needed, read the stored <field>_id value directly.",
    reference: "https://docs.djangoproject.com/en/6.0/topics/db/optimization/#use-foreign-key-values-directly",
};

pub(super) type ImportedRelations = HashMap<(String, String), Option<[Location; 2]>>;

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    expression: Node<'tree>,
) -> Option<AgentFinding> {
    let (relation, "id") = attribute(expression, file.source)? else {
        return None;
    };
    let (receiver, name) = attribute(relation, file.source)?;
    let statement = read_statement(expression)?;
    let query = fresh_query(file, receiver, statement)?;
    let owner = query_owner(file, query)?;
    let [declaration, key] = relation_locations(file, owner, name)?;
    Some(DIRECT_ID.finding(
        location(file.path, expression, file.source),
        vec![location(file.path, query, file.source), declaration, key],
    ))
}

fn relation_locations<'tree>(
    file: &PythonBindings<'_, 'tree>,
    owner: Node<'tree>,
    name: &str,
) -> Option<[Location; 2]> {
    let resolved = static_value(&file.bindings, owner).0;
    if file.bindings.has_alias_member_write(owner) || file.bindings.has_alias_member_write(resolved) {
        return None;
    }
    if let Some(class) = file.bindings.class_definition(resolved) {
        return inspect_relation(file, class, name);
    }
    let target = file.bindings.imported_target(resolved)?.name;
    let cache_key = (target.clone(), name.to_owned());
    if let Some(locations) = file.django_foreign_keys.borrow().get(&cache_key) {
        return locations.clone();
    }
    let locations = imported_model(file, &target, |imported, class| {
        inspect_relation(imported, class, name)
    });
    file.django_foreign_keys
        .borrow_mut()
        .insert(cache_key, locations.clone());
    locations
}

fn inspect_relation<'tree>(
    file: &PythonBindings<'_, 'tree>,
    owner: Node<'tree>,
    name: &str,
) -> Option<[Location; 2]> {
    let members = stock_model(file, owner)?;
    if members.contains_key(format!("{name}_id").as_str()) {
        return None;
    }
    let declaration = members.get(name)?;
    let field = declaration.value.map(unparenthesized)?;
    if factory(file, field)?.as_str() != "ForeignKey" {
        return None;
    }
    let (positionals, options) = call_arguments(file.source, field)?;
    let target = positional_or_keyword(&positionals, &options, 0, "to")?;
    positional_or_keyword(&positionals, &options, 1, "on_delete")?;
    if positionals.len() > 2
        || ["name", "rel", "from_fields", "to_fields"]
            .into_iter()
            .any(|key| options.contains_key(key))
        || !literal_or_omitted(file, &options, "null", "false")
        || !literal_or_omitted(file, &options, "db_constraint", "true")
        || !literal_or_omitted(file, &options, "parent_link", "false")
        || options.get("to_field").is_some_and(|node| {
            let value = static_value(&file.bindings, *node).0;
            value.kind() != "none" && plain_string(value, file.source) != Some("id")
        })
    {
        return None;
    }
    let target = static_value(&file.bindings, target).0;
    let target_class = file.bindings.class_definition(target)?;
    let target_members = stock_model(file, target_class)?;
    let key = ordinary_id(file, &target_members)?.unwrap_or(target_class);
    Some([
        location(file.path, declaration.definition, file.source),
        location(file.path, key, file.source),
    ])
}

fn attribute<'source, 'tree>(
    expression: Node<'tree>,
    source: &'source str,
) -> Option<(Node<'tree>, &'source str)> {
    let expression = unparenthesized(expression);
    if expression.kind() != "attribute" {
        return None;
    }
    Some((
        expression.child_by_field_name("object")?,
        text(expression.child_by_field_name("attribute")?, source),
    ))
}

fn read_statement(expression: Node<'_>) -> Option<Node<'_>> {
    let mut current = expression_extent(expression);
    let mut parent = current.parent()?;
    if parent.kind() == "argument_list" && single_statement_expression(parent) == Some(current) {
        let call = parent.parent()?;
        if call.kind() != "call"
            || call.child_by_field_name("arguments") != Some(parent)
            || call.child_by_field_name("function")?.kind() != "identifier"
        {
            return None;
        }
        current = expression_extent(call);
        parent = current.parent()?;
    }
    if parent.kind() == "assignment"
        && parent.child_by_field_name("right") == Some(current)
        && parent.child_by_field_name("left")?.kind() == "identifier"
    {
        current = parent;
        parent = current.parent()?;
    }
    (matches!(parent.kind(), "expression_statement" | "return_statement")
        && single_statement_expression(parent) == Some(current))
    .then_some(parent)
}

fn expression_extent(expression: Node<'_>) -> Node<'_> {
    std::iter::successors(Some(expression), Node::parent)
        .take_while(|node| *node == expression || node.kind() == "parenthesized_expression")
        .last()
        .unwrap_or(expression)
}

fn fresh_query<'tree>(
    file: &PythonBindings<'_, 'tree>,
    receiver: Node<'tree>,
    statement: Node<'tree>,
) -> Option<Node<'tree>> {
    let receiver = unparenthesized(receiver);
    if receiver.kind() == "call" {
        return Some(receiver);
    }
    let (body, Scope::Function(_)) = scopes(receiver).next()? else {
        return None;
    };
    let (value, declaration) = file
        .bindings
        .private_local_binding(receiver, body.end_byte())?;
    let prior = std::iter::successors(statement.prev_named_sibling(), Node::prev_named_sibling)
        .find(|node| !node.is_extra())?;
    (declaration.kind() == "assignment" && declaration.parent() == Some(prior)).then_some(value)
}

fn query_owner<'tree>(file: &PythonBindings<'_, 'tree>, query: Node<'tree>) -> Option<Node<'tree>> {
    let (manager, "get") = attribute(query.child_by_field_name("function")?, file.source)? else {
        return None;
    };
    let (class, "objects") = attribute(manager, file.source)? else {
        return None;
    };
    call_arguments(file.source, query)?;
    Some(class)
}

type Members<'source, 'tree> = BTreeMap<&'source str, Member<'tree>>;

fn stock_model<'source, 'tree>(
    file: &PythonBindings<'source, 'tree>,
    class: Node<'tree>,
) -> Option<Members<'source, 'tree>> {
    let base = direct_model_base(file, class)?;
    if file.bindings.has_alias_member_write(base) {
        return None;
    }
    let members = stable_members(file, class)?;
    if !persisted_model(file, &members, false)
        || [
            "__init__",
            "__new__",
            "__getattribute__",
            "__getattr__",
            "__setattr__",
            "__slots__",
            "__dict__",
            "_meta",
            "from_db",
            "pk",
        ]
        .into_iter()
        .any(|name| members.contains_key(name))
    {
        return None;
    }
    if let Some(meta) = members.get("Meta") {
        let meta = class_members(file, meta.definition)?;
        if ["default_manager_name", "base_manager_name", "swappable"]
            .into_iter()
            .any(|name| meta.contains_key(name))
        {
            return None;
        }
    }
    for (&name, member) in &members {
        if name == "Meta" {
            continue;
        }
        let value = member.value.map(unparenthesized);
        if name == "objects" {
            let value = value?;
            let (positionals, options) = call_arguments(file.source, value)?;
            if factory(file, value)?.as_str() != "Manager"
                || !positionals.is_empty()
                || !options.is_empty()
            {
                return None;
            }
        } else if let Some(value) = value {
            let constructor = factory(file, value)?;
            if !constructor.ends_with("Field") && constructor != "ForeignKey" {
                return None;
            }
            let (positionals, options) = call_arguments(file.source, value)?;
            if positionals.len() > 2 || options.contains_key("name") {
                return None;
            }
            if positionals.len() == 2
                && constructor != "ForeignKey"
                && constructor != "OneToOneField"
            {
                // A positional Field name could introduce a different model attribute.
                return None;
            }
        }
    }
    Some(members)
}

fn ordinary_id<'tree>(
    file: &PythonBindings<'_, 'tree>,
    members: &Members<'_, 'tree>,
) -> Option<Option<Node<'tree>>> {
    let mut key = None;
    for (&name, member) in members {
        if matches!(name, "objects" | "Meta") {
            continue;
        }
        let Some(value) = member.value.map(unparenthesized) else {
            if name == "id" {
                return None;
            }
            continue;
        };
        let (_, options) = call_arguments(file.source, value)?;
        if name == "id" {
            let constructor = factory(file, value)?;
            let primary = *options.get("primary_key")?;
            if !matches!(
                constructor.as_str(),
                "AutoField" | "BigAutoField" | "SmallAutoField"
            ) || static_value(&file.bindings, primary).0.kind() != "true"
            {
                return None;
            }
            key = Some(member.definition);
        } else if !literal_or_omitted(file, &options, "primary_key", "false") {
            return None;
        }
    }
    Some(key)
}

fn factory<'tree>(file: &PythonBindings<'_, 'tree>, call: Node<'tree>) -> Option<String> {
    if call.kind() != "call" {
        return None;
    }
    let callee = call.child_by_field_name("function")?;
    if file.bindings.has_alias_member_write(callee) {
        return None;
    }
    let resolved = file.bindings.resolve_aliases(callee)?.name;
    let (module, name) = resolved.rsplit_once('.')?;
    matches!(
        module,
        "django.db.models"
            | "django.db.models.fields"
            | "django.db.models.fields.related"
            | "django.db.models.fields.json"
            | "django.db.models.fields.generated"
            | "django.db.models.manager"
    )
    .then(|| name.to_owned())
}

fn positional_or_keyword<'tree>(
    positionals: &[Node<'tree>],
    options: &Keywords<'_, 'tree>,
    index: usize,
    name: &str,
) -> Option<Node<'tree>> {
    match (positionals.get(index), options.get(name)) {
        (Some(value), None) | (None, Some(value)) => Some(*value),
        _ => None,
    }
}

fn literal_or_omitted<'tree>(
    file: &PythonBindings<'_, 'tree>,
    options: &Keywords<'_, 'tree>,
    name: &str,
    kind: &str,
) -> bool {
    options
        .get(name)
        .is_none_or(|value| static_value(&file.bindings, *value).0.kind() == kind)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::framework_checks::run_framework_checks;

    #[test]
    fn finds_fresh_django_foreign_key_id_reads() {
        let source = r#"from django.db import models as orm
from django.db.models.fields.related import ForeignKey as FK
from django.db.models.base import Model as Base
from external import Target, CustomManager

class Blog(orm.Model):
    title = orm.CharField(max_length=120)

class Author(Base):
    id = orm.BigAutoField(primary_key=True)
    slug = orm.SlugField(unique=True)

Field = FK

class Entry(Base):
    blog = orm.ForeignKey(Blog, orm.CASCADE, related_name="+")
    writer = Field(to=Author, on_delete=orm.PROTECT, to_field="id", db_column="writer_key", related_name="+")
    maybe_blog = Field(Blog, orm.PROTECT, null=True, related_name="+")
    unconstrained = Field(Blog, orm.DO_NOTHING, db_constraint=False, related_name="+")
    external = Field(Target, orm.PROTECT)
    unresolved = Field("Blog", orm.PROTECT, related_name="+")
    other_key = Field(Author, orm.PROTECT, to_field="slug", related_name="+")
    objects = orm.Manager()

class StorageOverride(orm.Model):
    article = Field(Author, orm.PROTECT)
    article_id = orm.IntegerField()

class CustomKey(orm.Model):
    key = orm.BigAutoField(primary_key=True)
    id = orm.IntegerField()

class ManagerTarget(orm.Model):
    objects = CustomManager()

class Other(orm.Model):
    blog = Field(Blog, orm.PROTECT)
    custom = Field(CustomKey, orm.PROTECT)
    managed = Field(ManagerTarget, orm.PROTECT)
    objects = CustomManager()

class NoIdJoin(orm.Model):
    custom = Field(CustomKey, orm.PROTECT)
    managed = Field(ManagerTarget, orm.PROTECT)
    replaced = Field(Blog, orm.PROTECT)
    replaced = orm.IntegerField()

class Patched(orm.Model):
    blog = Field(Blog, orm.PROTECT)

Patched.objects.get = custom_get

def inline(key):
    return Entry.objects.get(pk=key).blog.id # expected

def adjacent(key):
    row = Entry.objects.get(pk=key)
    # A comment does not affect the relation cache.
    return row.writer.id # expected

def direct_argument(key):
    print((Entry.objects.get(pk=key).writer).id) # expected

EntryAlias = Entry

def model_alias(key):
    return EntryAlias.objects.get(pk=key).writer.id # expected

class ImplicitManager(orm.Model):
    blog = Field(Blog, orm.PROTECT)

def no_custom_manager(key):
    return ImplicitManager.objects.get(pk=key).blog.id # expected

def quiet(key, entry: Entry, request, options):
    print(entry.blog.id)
    print(request.user.id)
    print(Entry.blog.id)
    print(Entry.objects.get(pk=key).blog_id)
    print(Entry.objects.get(pk=key).maybe_blog.id)
    print(Entry.objects.get(pk=key).unconstrained.id)
    print(Entry.objects.get(pk=key).external.id)
    print(Entry.objects.get(pk=key).unresolved.id)
    print(Entry.objects.get(pk=key).other_key.id)
    print(StorageOverride.objects.get(pk=key).article.id)
    print(Other.objects.get(pk=key).blog.id)
    print(NoIdJoin.objects.get(pk=key).custom.id)
    print(NoIdJoin.objects.get(pk=key).managed.id)
    print(NoIdJoin.objects.get(pk=key).replaced.id)
    print(Patched.objects.get(pk=key).blog.id)
    print(Entry.objects.get(**options).blog.id)
    print(Entry.objects.select_related("blog").get(pk=key).blog.id)
    print(Entry.objects.prefetch_related("blog").get(pk=key).blog.id)
    print(Entry.objects.only("id").get(pk=key).blog.id)
    Entry.objects.get(pk=key).blog.id = key
    Entry.objects.get(pk=key).blog.id += 1
    del Entry.objects.get(pk=key).blog.id

def previously_loaded(key):
    row = Entry.objects.get(pk=key)
    print(row.blog)
    return row.blog.id

def used_later(key):
    row = Entry.objects.get(pk=key)
    print(row.blog.id)
    return row.blog.title

def escaped(key):
    row = Entry.objects.get(pk=key)
    warm(row)
    return row.blog.id

def reassigned(key):
    row = Entry.objects.get(pk=key)
    row = custom_get()
    return row.blog.id
"#;
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("models.py"), source).unwrap();
        let mut actual = run_framework_checks(directory.path(), &["models.py".to_owned()])
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(DIRECT_ID.id))
            .map(|finding| {
                assert_eq!(finding.related_locations.as_ref().unwrap().len(), 3);
                finding.location.range.start_line
            })
            .collect::<Vec<_>>();
        actual.sort_unstable();
        let expected: Vec<_> = source
            .lines()
            .enumerate()
            .filter(|(_, line)| line.ends_with("# expected"))
            .map(|(index, _)| index as u32 + 1)
            .collect();
        assert_eq!(actual, expected);
    }
}
