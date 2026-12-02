use std::collections::{BTreeMap, BTreeSet};

use tree_sitter::Node;

use super::arguments::{call_arguments, plain_string, static_value};
use super::calls::local_module;
use super::{
    children, descendants, location, text, unparenthesized, AgentFinding, PythonBindings, Rule,
};

const DJANGO_BACKEND: &str = "django.template.backends.django.DjangoTemplates";

pub(super) const BACKEND_AUTOESCAPE_DISABLED: Rule = Rule {
    id: "django-template-backend-autoescape-disabled",
    category: "security",
    subcategories: &["output.html"],
    title: "Django template backend explicitly disables HTML escaping",
    message: "Keep HTML autoescaping enabled for this backend when it renders HTML. A dedicated backend for non-HTML templates can opt out.",
    reference: "https://docs.djangoproject.com/en/5.2/topics/templates/#django.template.backends.django.DjangoTemplates",
};

pub(super) const HASHIDS_SECRET_KEY: Rule = Rule {
    id: "django-hashids-uses-secret-key",
    category: "security",
    subcategories: &["auth.credentials"],
    title: "Hashids uses the Django application secret as its salt",
    message: "Use a separate salt for Hashids. Reserve the Django SECRET_KEY for the framework's signing and security features.",
    reference: "https://docs.djangoproject.com/en/5.2/ref/settings/#secret-key",
};

pub(super) fn inspect_templates<'tree>(
    file: &PythonBindings<'_, 'tree>,
    root: Node<'tree>,
) -> Vec<AgentFinding> {
    if !settings_path(file.path) || !file.source.contains(DJANGO_BACKEND) {
        return Vec::new();
    }
    let Some(engines) = inspect_engine_declarations(root, file.source) else {
        return Vec::new();
    };
    if engines.disabled.is_empty() {
        return Vec::new();
    }
    let related = engines
        .identities
        .into_iter()
        .map(|node| {
            let mut evidence = location(file.path, node, file.source);
            evidence.snippet = "Template backend or alias declared here".into();
            evidence
        })
        .collect::<Vec<_>>();
    engines
        .disabled
        .into_iter()
        .map(|autoescape| {
            BACKEND_AUTOESCAPE_DISABLED.finding(
                location(file.path, autoescape, file.source),
                related.clone(),
            )
        })
        .collect()
}

fn settings_path(path: &str) -> bool {
    let mut parts = path.rsplit('/');
    let Some(file) = parts.next() else {
        return false;
    };
    file == "settings.py" || file.ends_with(".py") && parts.next() == Some("settings")
}

#[derive(Default)]
struct Engines<'tree> {
    identities: Vec<Node<'tree>>,
    disabled: Vec<Node<'tree>>,
}

fn inspect_engine_declarations<'tree>(root: Node<'tree>, source: &str) -> Option<Engines<'tree>> {
    let mut references = descendants(root)
        .filter(|node| node.kind() == "identifier" && text(*node, source) == "TEMPLATES");
    let name = references.next()?;
    if references.next().is_some() {
        return None;
    }
    let assignment = name.parent()?;
    if assignment.kind() != "assignment"
        || assignment.child_by_field_name("left") != Some(name)
        || !assignment.parent().is_some_and(|statement| {
            statement.kind() == "expression_statement" && statement.parent() == Some(root)
        })
    {
        return None;
    }
    let definitions = unparenthesized(assignment.child_by_field_name("right")?);
    if !matches!(definitions.kind(), "list" | "tuple") || definitions.has_error() {
        return None;
    }
    let mut names = BTreeSet::new();
    let mut engines = Engines::default();
    for entry in children(definitions).filter(|node| !node.is_extra()) {
        let entry = dictionary(entry, source)?;
        let backend = *entry.get("BACKEND")?;
        let backend_name = plain_string(backend, source)?;
        let default_alias = backend_name.rsplit('.').nth(1)?;
        engines.identities.push(backend);
        let alias = match entry.get("NAME") {
            Some(name) => {
                engines.identities.push(*name);
                plain_string(*name, source)?
            }
            None => default_alias,
        };
        if !names.insert(alias) {
            return None;
        }
        if backend_name != DJANGO_BACKEND {
            continue;
        }
        if let Some(options) = entry.get("OPTIONS") {
            if let Some(autoescape) = dictionary(*options, source)?.get("autoescape").copied() {
                let autoescape = unparenthesized(autoescape);
                if autoescape.kind() == "false" {
                    engines.disabled.push(autoescape);
                }
            }
        }
    }
    Some(engines)
}

fn dictionary<'source, 'tree>(
    node: Node<'tree>,
    source: &'source str,
) -> Option<BTreeMap<&'source str, Node<'tree>>> {
    let node = unparenthesized(node);
    if node.kind() != "dictionary" {
        return None;
    }
    let mut entries = BTreeMap::new();
    for entry in children(node).filter(|node| !node.is_extra()) {
        let key = plain_string(entry.child_by_field_name("key")?, source)?;
        if entries
            .insert(key, entry.child_by_field_name("value")?)
            .is_some()
        {
            return None;
        }
    }
    Some(entries)
}

pub(super) fn inspect_hashids<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
) -> Option<AgentFinding> {
    let function = call.child_by_field_name("function")?;
    let target = file.bindings.resolve_aliases(function)?;
    if target.name != "hashids.Hashids"
        || local_module(file.project, file.path, &target.name)
        || file.bindings.has_alias_member_write(function)
    {
        return None;
    }
    let (positionals, keywords) = call_arguments(file.source, call)?;
    let names = ["salt", "min_length", "alphabet"];
    if positionals.len() > names.len()
        || keywords
            .keys()
            .any(|key| !names[positionals.len()..].contains(key))
    {
        return None;
    }
    let salt = positionals
        .first()
        .copied()
        .or_else(|| keywords.get("salt").copied())?;
    let settings = file.bindings.resolve_aliases(salt)?;
    if settings.name != "django.conf.settings.SECRET_KEY"
        || local_module(file.project, file.path, &settings.name)
        || file.bindings.has_alias_member_write(salt)
    {
        return None;
    }
    let mut primary = location(file.path, salt, file.source);
    primary.snippet = "Django SECRET_KEY used as a Hashids salt".into();
    let mut related = [target.import?, settings.import?]
        .into_iter()
        .map(|import| location(file.path, import, file.source))
        .collect::<Vec<_>>();
    related.push(location(file.path, function, file.source));
    let (_, declarations) = static_value(&file.bindings, salt);
    related.extend(declarations.into_iter().map(|declaration| {
        let mut evidence = location(file.path, declaration, file.source);
        evidence.snippet = "Selected salt value assigned here".into();
        evidence
    }));
    Some(HASHIDS_SECRET_KEY.finding(primary, related))
}
