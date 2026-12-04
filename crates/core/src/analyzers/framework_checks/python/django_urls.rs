use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::path::Path;

use tree_sitter::Node;

use super::arguments::{Argument, argument_at, call_arguments, plain_string};
use super::compatibility::imported;
use super::django::{
    PatternKind, assigned_value, imported_view, pattern_kind, url_pattern_list, view_target,
};
use super::django_view_import_identity::{Identity, resolve as canonical_import};
use super::{
    AgentFinding, PythonBindings, Rule, Scope, children, descendants, location, scopes, text,
    unparenthesized,
};

pub(super) const DUPLICATE_PATH: Rule = Rule {
    id: "python-django-duplicate-url-path",
    category: "correctness",
    subcategories: &["correctness.routing"],
    title: "Django registers the same path and view twice",
    message: "For this path, Django dispatches to the earlier registration. Check whether the later entry's defaults or reverse lookup are needed before removing it.",
    reference: "https://docs.djangoproject.com/en/5.2/topics/http/urls/#how-django-processes-a-request",
};

pub(super) const CONFLICTING_PATH: Rule = Rule {
    id: "python-django-conflicting-url-path",
    title: "Django registers the same path for different views",
    message: "Django matches the earlier entry before this one. Give the two views distinct routes or keep the intended view.",
    ..DUPLICATE_PATH
};

pub(super) const PATH_ALIASES: Rule = Rule {
    id: "python-django-url-path-with-different-names",
    title: "Django registers one path under two names",
    message: "The entries declare different reverse lookup names. Requests select the earlier entry. Confirm that both names are needed and that the earlier entry has the intended defaults.",
    ..DUPLICATE_PATH
};

pub(super) const DUPLICATE_NAME: Rule = Rule {
    id: "python-django-duplicate-url-name",
    title: "Django gives routes to different views the same reverse lookup name",
    message: "These routes accept the same reverse lookup arguments. Give them distinct names so URL generation selects the intended path.",
    reference: "https://docs.djangoproject.com/en/5.2/topics/http/urls/#naming-url-patterns",
    ..DUPLICATE_PATH
};

struct Route<'file, 'tree> {
    pattern: &'file str,
    kind: PatternKind,
    view: View,
    name: Option<&'file str>,
    call: Node<'tree>,
}

#[derive(PartialEq, Eq)]
enum View {
    File(String, String),
    Import(String),
    TemplateView(String),
}

type Capture<'file> = (&'file str, &'file str);

pub(super) fn inspect<'tree>(
    file: &PythonBindings<'_, 'tree>,
    module: Node<'tree>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(patterns) = url_pattern_list(file, module) else {
        return;
    };
    if descendants(module).any(|node| {
        node.start_byte() >= patterns.end_byte()
            && node.kind() == "identifier"
            && text(node, file.source) == "urlpatterns"
            && scopes(node)
                .next()
                .is_some_and(|(_, scope)| scope == Scope::Module)
    }) {
        // A later reference can mutate or reorder the list before Django sees it.
        return;
    }
    let root = file.project.canonicalize().ok();
    let routes: Vec<_> = children(patterns)
        .filter_map(|call| resolve_route(file, root.as_deref(), call))
        .collect();
    let mut by_path = HashMap::<_, &Route<'_, '_>>::new();
    let mut by_name = HashMap::<_, Vec<&Route<'_, '_>>>::new();
    for route in &routes {
        if let Some(key) = reverse_key(file, route) {
            let prior = by_name.entry(key).or_default();
            if let Some(other) = prior
                .iter()
                .find(|other| other.pattern != route.pattern && other.view != route.view)
            {
                findings.push(finding(file, &DUPLICATE_NAME, route.call, other.call));
            }
            prior.push(route);
        }
        match by_path.entry((route.kind, route.pattern)) {
            Entry::Vacant(entry) => {
                entry.insert(route);
            }
            Entry::Occupied(entry) => {
                let prior = entry.get();
                let rule = if prior.view != route.view {
                    &CONFLICTING_PATH
                } else if matches!((prior.name, route.name), (Some(a), Some(b)) if a != b) {
                    &PATH_ALIASES
                } else {
                    &DUPLICATE_PATH
                };
                findings.push(finding(file, rule, route.call, prior.call));
            }
        }
    }
}

fn resolve_route<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    root: Option<&Path>,
    call: Node<'tree>,
) -> Option<Route<'file, 'tree>> {
    let call = unparenthesized(call);
    let kind = pattern_kind(file, call)?;
    let Argument::Value(pattern) = argument_at(call, 0, "route", file.source)? else {
        return None;
    };
    let pattern = assigned_value(file, pattern);
    let pattern = literal(pattern, file.source, kind == PatternKind::Regex)?;
    let name = match argument_at(call, 3, "name", file.source)? {
        Argument::Value(value) => literal(assigned_value(file, value), file.source, false),
        Argument::Omitted => None,
    };
    let view = match view_target(file, call) {
        Some((target, false)) => View::File(file.path.to_owned(), target),
        Some((target, true)) => {
            if let Some((root, initial)) = root.and_then(|root| {
                imported_view(root, Path::new(file.path), &target).map(|initial| (root, initial))
            }) {
                match canonical_import(root, initial) {
                    Identity::Local(path, name) => View::File(path, name),
                    Identity::Unresolved => return None,
                }
            } else {
                View::Import(target)
            }
        }
        None => template_view(file, call)?,
    };
    Some(Route {
        pattern,
        kind,
        view,
        name,
        call,
    })
}

fn template_view<'tree>(file: &PythonBindings<'_, 'tree>, route: Node<'tree>) -> Option<View> {
    let Argument::Value(view) = argument_at(route, 1, "view", file.source)? else {
        return None;
    };
    let view = assigned_value(file, view);
    let callee = unparenthesized(view.child_by_field_name("function")?);
    let method = callee.child_by_field_name("attribute")?;
    if text(method, file.source) != "as_view" {
        return None;
    }
    let class = unparenthesized(callee.child_by_field_name("object")?);
    if !matches!(
        imported(file, class).as_deref(),
        Some("django.views.generic.TemplateView" | "django.views.generic.base.TemplateView")
    ) || file.bindings.has_alias_member_write(class)
    {
        return None;
    }
    let (args, keywords) = call_arguments(file.source, view)?;
    if !args.is_empty() || keywords.len() != 1 {
        return None;
    }
    let template = literal(*keywords.get("template_name")?, file.source, false)?;
    (!template.is_empty()).then(|| View::TemplateView(template.to_owned()))
}

fn literal<'file>(node: Node<'_>, source: &'file str, raw_regex: bool) -> Option<&'file str> {
    if let Some(value) = plain_string(node, source) {
        return Some(value);
    }
    if node.kind() != "string" || node.has_error() {
        return None;
    }
    let mut parts = children(node);
    let prefix = text(parts.next()?, source);
    let content = parts.next()?;
    if content.kind() == "string_end" && prefix.starts_with(['\'', '"', 'r', 'R', 'u', 'U']) {
        return Some("");
    }
    // Raw strings preserve backslashes in regular expressions.
    (raw_regex
        && prefix.starts_with(['r', 'R'])
        && content.kind() == "string_content"
        && parts.next()?.kind() == "string_end")
        .then(|| text(content, source))
}

fn reverse_key<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    route: &Route<'file, 'tree>,
) -> Option<(&'file str, Vec<Capture<'file>>)> {
    let name = route.name.filter(|name| !name.contains(':'))?;
    if route.kind != PatternKind::Path {
        return None;
    }
    if let Argument::Value(kwargs) = argument_at(route.call, 2, "kwargs", file.source)? {
        let kwargs = assigned_value(file, kwargs);
        if !(kwargs.kind() == "none"
            || (kwargs.kind() == "dictionary" && children(kwargs).all(|node| node.is_extra())))
        {
            // Defaults participate in reverse lookup and can disambiguate the name.
            return None;
        }
    }
    let mut captures = Vec::new();
    for capture in route.pattern.split('<').skip(1) {
        let (capture, _) = capture.split_once('>')?;
        let (converter, parameter) = capture.split_once(':').unwrap_or(("str", capture));
        if !matches!(converter, "str" | "int" | "slug" | "uuid" | "path")
            || parameter.is_empty()
            || !parameter.bytes().enumerate().all(|(index, byte)| {
                byte == b'_' || byte.is_ascii_alphabetic() || (index > 0 && byte.is_ascii_digit())
            })
        {
            return None;
        }
        captures.push((parameter, converter));
    }
    captures.sort_unstable();
    if captures.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return None;
    }
    Some((name, captures))
}

fn finding(
    file: &PythonBindings<'_, '_>,
    rule: &Rule,
    later: Node<'_>,
    earlier: Node<'_>,
) -> AgentFinding {
    rule.finding(
        location(file.path, later, file.source),
        vec![location(file.path, earlier, file.source)],
    )
}
