use std::collections::HashSet;
use std::path::Path;

use autoreview_langsupport::Language;
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Location};
use tree_sitter::Node;

use super::super::run_sources;
use super::arguments::{call_arguments, plain_string};
use super::bindings::{scopes, Scope, Target};
use super::calls::local_module;
use super::django::{annotated_requests, url_pattern_list};
use super::{children, descendants, location, text, unparenthesized, PythonBindings, Rule};
use crate::analyzers::artifact_policy::compile_policy_paths;

const EXEMPT: &str = "django.views.decorators.csrf.csrf_exempt";
const LOGIN: &str = "django.contrib.auth.decorators.login_required";
const POST: &str = "django.views.decorators.http.require_POST";

pub(super) const RULE: Rule = Rule {
    id: "python-django-csrf-exempt-session-post",
    category: "security",
    subcategories: &["web.csrf"],
    title: "Django exempts a session-authenticated POST route from CSRF protection",
    message: "Keep Django CSRF protection enabled for this session-authenticated POST route.",
    reference: "https://docs.djangoproject.com/en/5.2/ref/csrf/",
};

pub(in super::super) fn run(
    project: &Path,
    paths: &[String],
    selected_urlconfs: &[String],
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    if selected_urlconfs.is_empty() {
        return Vec::new();
    }
    let patterns = match compile_policy_paths(selected_urlconfs) {
        Ok(patterns) => patterns,
        Err(error) => {
            coverage.push(AnalysisCoverageIssue {
                analyzer: "autoreview-frameworks".into(),
                reason: "invalid_policy_glob".into(),
                scope: "rule".into(),
                path: Some(".autoreview/config.yaml".into()),
                line: None,
                rule: Some(RULE.id.into()),
                detail: format!("artifactChecks.djangoCsrfExemptSessionPosts contains an invalid path glob ({error})."),
            });
            return Vec::new();
        }
    };
    let selected = paths
        .iter()
        .filter(|path| patterns.is_match(path))
        .cloned()
        .collect::<Vec<_>>();
    run_sources(
        project,
        &selected,
        |language| language == Language::Python,
        |path, source, tree, _| {
            if path.ends_with(".pyi")
                || !source.contains("csrf_exempt")
                || !source.contains("urlpatterns")
            {
                return Vec::new();
            }
            let file = PythonBindings::new(tree, source, project, path);
            local_routes(&file, tree).into_iter().map(|route| {
            let mut finding = RULE.finding(route.exemption, route.related);
            finding.message = format!("Keep Django CSRF protection enabled for this session-authenticated POST to {:?}.", route.route);
            finding
        }).collect()
        },
    )
}

pub(super) struct SessionPostRoute<'file> {
    pub(super) route: &'file str,
    pub(super) exemption: Location,
    pub(super) related: Vec<Location>,
}

// These are local URLConf facts. The caller must establish that this module is
// active and that the route uses Django's session and authentication middleware.
pub(super) fn local_routes<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    module: Node<'tree>,
) -> Vec<SessionPostRoute<'file>> {
    let Some(patterns) = url_pattern_list(file, module) else {
        return Vec::new();
    };
    if descendants(module).any(|node| {
        node.start_byte() >= patterns.end_byte()
            && node.kind() == "identifier"
            && text(node, file.source) == "urlpatterns"
            && scopes(node)
                .next()
                .is_some_and(|(_, scope)| scope == Scope::Module)
    }) {
        return Vec::new();
    }

    let mut seen = HashSet::new();
    let mut proven = Vec::new();
    for call in children(patterns).filter(|node| !node.is_extra()) {
        let Some((route, callback, target)) = fixed_pattern(file, unparenthesized(call)) else {
            // An unresolved earlier entry might match later literal routes.
            break;
        };
        let Some((function, wrapper, evidence)) = callback_function(file, callback) else {
            // An unresolved callback may instead expand to nested URL patterns.
            break;
        };
        if !seen.insert(route) {
            continue;
        }
        let Some((exemption, evidence)) = session_post(file, function, wrapper, evidence) else {
            continue;
        };
        let mut nodes: Vec<_> = [Some(call), target.import]
            .into_iter()
            .flatten()
            .chain(evidence)
            .collect();
        nodes.sort_unstable_by_key(|node| node.start_byte());
        nodes.dedup_by_key(|node| node.start_position().row);
        proven.push(SessionPostRoute {
            route,
            exemption: location(file.path, exemption, file.source),
            related: nodes
                .into_iter()
                .filter(|node| node.start_position().row != exemption.start_position().row)
                .map(|node| location(file.path, node, file.source))
                .collect(),
        });
    }
    proven
}

fn fixed_pattern<'file, 'tree>(
    file: &PythonBindings<'file, 'tree>,
    call: Node<'tree>,
) -> Option<(&'file str, Node<'tree>, Target<'tree>)> {
    let target = stock(file, call.child_by_field_name("function")?)?;
    if !matches!(
        target.name.as_str(),
        "django.urls.path" | "django.urls.conf.path"
    ) {
        return None;
    }
    let (args, mut keywords) = call_arguments(file.source, call)?;
    let [route, callback] = args.as_slice() else {
        return None;
    };
    if let Some(name) = keywords.remove("name") {
        plain_string(name, file.source)?;
    }
    if !keywords.is_empty() {
        return None;
    }
    let route = plain_string(*route, file.source)?;
    if route.starts_with('/')
        || !route
            .bytes()
            .all(|part| part.is_ascii_alphanumeric() || matches!(part, b'/' | b'-' | b'_' | b'.'))
    {
        return None;
    }
    Some((route, unparenthesized(*callback), target))
}

type Callback<'tree> = (Node<'tree>, Option<Node<'tree>>, Vec<Node<'tree>>);

fn callback_function<'tree>(
    file: &PythonBindings<'_, 'tree>,
    callback: Node<'tree>,
) -> Option<Callback<'tree>> {
    let mut owner = callback;
    let mut evidence = Vec::new();
    while let Some((value, declaration)) = file.bindings.value_with_module_scope(owner) {
        if file.bindings.writes_through_object_alias(owner, |_| true) {
            return None;
        }
        evidence.push(declaration);
        owner = value;
    }
    let wrapper = if owner.kind() == "call" {
        let target = stock(file, owner.child_by_field_name("function")?)?;
        if target.name != EXEMPT {
            return None;
        }
        let (args, options) = call_arguments(file.source, owner)?;
        let [view] = args.as_slice() else {
            return None;
        };
        if !options.is_empty() {
            return None;
        }
        evidence.extend(target.import);
        let wrapper = owner;
        owner = unparenthesized(*view);
        Some(wrapper)
    } else {
        None
    };
    if file.bindings.writes_through_object_alias(owner, |_| true) {
        return None;
    }
    let function = file.bindings.route_function(owner)?;
    let definition = function.parent()?;
    match definition.kind() {
        "module" => {}
        "decorated_definition" if definition.parent()?.kind() == "module" => {
            for decorator in children(definition).filter(|node| node.kind() == "decorator") {
                let expression = children(decorator).find(|part| !part.is_extra())?;
                let target = stock(file, expression)?;
                if !matches!(
                    target.name.as_str(),
                    EXEMPT
                        | LOGIN
                        | POST
                        | "django.views.decorators.csrf.csrf_protect"
                        | "django.views.decorators.http.require_GET"
                ) {
                    return None;
                }
            }
        }
        _ => return None,
    }
    Some((function, wrapper, evidence))
}

fn session_post<'tree>(
    file: &PythonBindings<'_, 'tree>,
    function: Node<'tree>,
    wrapper: Option<Node<'tree>>,
    mut evidence: Vec<Node<'tree>>,
) -> Option<(Node<'tree>, Vec<Node<'tree>>)> {
    let definition = function.parent()?;
    if definition.kind() != "decorated_definition" {
        return None;
    }
    let mut decorators = children(definition).filter(|node| node.kind() == "decorator");
    let exemption = match wrapper {
        Some(call) => call,
        None => bound_decorator(file, decorators.next()?, EXEMPT, &mut evidence)?,
    };
    bound_decorator(file, decorators.next()?, LOGIN, &mut evidence)?;
    bound_decorator(file, decorators.next()?, POST, &mut evidence)?;
    if decorators.next().is_some() {
        return None;
    }
    session_write(file, function, &mut evidence)?;
    Some((exemption, evidence))
}

fn bound_decorator<'tree>(
    file: &PythonBindings<'_, 'tree>,
    node: Node<'tree>,
    expected: &str,
    evidence: &mut Vec<Node<'tree>>,
) -> Option<Node<'tree>> {
    let expression = children(node).find(|part| !part.is_extra())?;
    let target = stock(file, expression)?;
    if target.name != expected {
        return None;
    }
    evidence.push(node);
    evidence.extend(target.import);
    Some(node)
}

fn session_write<'tree>(
    file: &PythonBindings<'_, 'tree>,
    function: Node<'tree>,
    evidence: &mut Vec<Node<'tree>>,
) -> Option<()> {
    let params = function.child_by_field_name("parameters")?;
    let mut params = children(params).filter(|node| !node.is_extra());
    if params.next()?.kind() != "typed_parameter" || params.next().is_some() {
        return None;
    }
    let requests = annotated_requests(file, function);
    let [(request, annotation, false)] = requests.as_slice() else {
        return None;
    };
    let mut body = children(function.child_by_field_name("body")?).filter(|node| !node.is_extra());
    let statement = body
        .next()
        .filter(|node| node.kind() == "expression_statement")?;
    let assign = children(statement).find(|node| !node.is_extra())?;
    if assign.kind() != "assignment" || assign.child_by_field_name("type").is_some() {
        return None;
    }
    let write = unparenthesized(assign.child_by_field_name("left")?);
    let mapping = unparenthesized(write.child_by_field_name("value")?);
    if write.kind() != "subscript"
        || mapping.kind() != "attribute"
        || text(mapping.child_by_field_name("attribute")?, file.source) != "session"
    {
        return None;
    }
    let mut cursor = write.walk();
    let mut keys = write.children_by_field_name("subscript", &mut cursor);
    let key = plain_string(keys.next()?, file.source)?;
    if keys.next().is_some() || key.starts_with('_') {
        return None;
    }
    plain_string(assign.child_by_field_name("right")?, file.source)?;
    let receiver = mapping.child_by_field_name("object")?;
    if file.unchanged_parameter_with_writes(receiver, function, |target| target == write)?
        != *request
    {
        return None;
    }

    // Restrict the proof to an unconditional mutation and stock response.
    // Unknown statements can authenticate the caller independently.
    let result = body
        .next()
        .filter(|node| node.kind() == "return_statement")?;
    if body.next().is_some() {
        return None;
    }
    let response = children(result).find(|node| !node.is_extra())?;
    let response = unparenthesized(response);
    let target = stock(file, response.child_by_field_name("function")?)?;
    if !matches!(
        target.name.as_str(),
        "django.http.HttpResponse" | "django.http.response.HttpResponse"
    ) {
        return None;
    }
    let (arguments, options) = call_arguments(file.source, response)?;
    let [message] = arguments.as_slice() else {
        return None;
    };
    plain_string(*message, file.source)?;
    if !options.is_empty() {
        return None;
    }

    evidence.extend([*annotation, statement, result]);
    evidence.extend(target.import);
    Some(())
}

fn stock<'tree>(file: &PythonBindings<'_, 'tree>, reference: Node<'tree>) -> Option<Target<'tree>> {
    let reference = unparenthesized(reference);
    let target = file.bindings.imported_target(reference)?;
    (!local_module(file.project, file.path, &target.name)
        && !file
            .bindings
            .writes_through_object_alias(reference, |_| true))
    .then_some(target)
}
