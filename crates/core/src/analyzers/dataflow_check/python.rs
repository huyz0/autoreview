pub(super) mod django;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use autoreview_dataflow::{
    lower,
    taint::{self, ParameterSource},
};
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue, Location, LocationRange, Side};
use tree_sitter::{Node, Tree};

use super::sam;
use super::{dsl::taint_finding, functions::python_functions, taint_rules::TaintRuleDef};
use crate::analyzers::framework_checks::python::{
    django_parameter_marker, parameter_name, pyramid_parameter_marker, PythonBindings,
    DJANGO_REDIRECT_LOCATION, DYNAMIC_STRING_SOURCE, FLASK_GENERATED_ORIGIN, FLASK_HTML_RESPONSE,
    FLASK_MAIL_HOST_HEADER, FLASK_MAIL_LINK_ORIGIN, FLASK_REDIRECT_LOCATION,
};

pub(super) struct EntryPoints<'a> {
    pub sam: &'a [sam::Handler],
    pub django: &'a [django::View],
    pub selected: &'a [ParameterSource],
}

pub(super) fn conventional_files(root: &Path) -> BTreeSet<PathBuf> {
    let mut paths = BTreeSet::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = directory.read_dir() else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if kind.is_dir()
                && !name.starts_with('.')
                && !matches!(
                    name.as_ref(),
                    "target" | "node_modules" | "vendor" | "venv" | "__pycache__"
                )
            {
                pending.push(entry.path());
            } else if kind.is_file()
                && matches!(
                    name.as_ref(),
                    "template.yaml"
                        | "template.yml"
                        | "template.json"
                        | "sam.yaml"
                        | "sam.yml"
                        | "urls.py"
                )
            {
                if let Ok(relative) = entry.path().strip_prefix(root) {
                    paths.insert(relative.to_path_buf());
                }
            }
        }
    }
    paths
}

pub(super) fn sqlalchemy_requirement_callers(root: &Path, changes: &[String]) -> BTreeSet<String> {
    let mut callers = BTreeSet::new();
    if !changes
        .iter()
        .any(|path| Path::new(path).ends_with("requirements.txt"))
    {
        return callers;
    }
    let Ok(root) = root.canonicalize() else {
        return callers;
    };
    let mut pending: Vec<_> = changes
        .iter()
        .map(Path::new)
        .filter(|path| {
            path.ends_with("requirements.txt")
                && PythonBindings::legacy_sqlalchemy_requirement(&root, path)
        })
        .filter_map(Path::parent)
        .map(|parent| root.join(parent))
        .collect();
    while let Some(directory) = pending.pop() {
        let Ok(entries) = directory.read_dir() else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if kind.is_dir()
                && !name.starts_with('.')
                && !matches!(
                    name.as_ref(),
                    "target" | "node_modules" | "vendor" | "venv" | "__pycache__"
                )
            {
                pending.push(entry.path());
            } else if kind.is_file() && name.ends_with(".py") {
                let path = entry.path();
                let Ok(relative) = path.strip_prefix(&root) else {
                    continue;
                };
                if crate::analyzers::artifact_policy::read_snapshot_file(&root, relative)
                    .is_some_and(|source| {
                        source.contains("sqlalchemy") && source.contains("execute")
                    })
                {
                    callers.insert(relative.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }
    callers
}

pub(super) fn run(
    root: &Path,
    path: &str,
    source: &str,
    tree: &Tree,
    rules: &[TaintRuleDef],
    entries: EntryPoints<'_>,
) -> (Vec<AgentFinding>, Vec<AnalysisCoverageIssue>) {
    let bindings = PythonBindings::new(tree.root_node(), source, root, path);
    let resolve = |callee| bindings.resolve(callee);
    let rules: Vec<_> = rules
        .iter()
        .filter(|rule| rule.language == "Python")
        .filter(|rule| {
            rule.id != "python-flask-request-to-outbound-origin" || source.contains("flask")
        })
        .filter(|rule| {
            entries.selected.is_empty()
                || entries
                    .selected
                    .iter()
                    .any(|source| rule.spec.takes_parameters_from(*source))
        })
        .collect();
    let mut findings = Vec::new();
    let mut coverage = Vec::new();
    let has_module_rules = rules
        .iter()
        .any(|rule| rule.spec.matches_read(DYNAMIC_STRING_SOURCE));
    use crate::analyzers::framework_checks::python::{
        OutboundSelection, PYTHON_OUTBOUND_PATH, REQUESTS_OUTBOUND_ORIGIN, URLLIB_OUTBOUND_ORIGIN,
    };
    let path_sinks = rules
        .iter()
        .any(|rule| rule.spec.matches_sink(PYTHON_OUTBOUND_PATH));
    let outbound = OutboundSelection {
        requests: source.contains("requests")
            && (path_sinks
                || rules
                    .iter()
                    .any(|rule| rule.spec.matches_sink(REQUESTS_OUTBOUND_ORIGIN))),
        urllib: source.contains("urllib")
            && (path_sinks
                || rules
                    .iter()
                    .any(|rule| rule.spec.matches_sink(URLLIB_OUTBOUND_ORIGIN))),
        path: path_sinks,
    };
    let outbound = (outbound.requests || outbound.urllib).then_some(outbound);
    let matches_sink = |sink| rules.iter().any(|rule| rule.spec.matches_sink(sink));
    let uses_flask_html = source.contains("flask") && matches_sink(FLASK_HTML_RESPONSE);
    let uses_flask_redirect = source.contains("flask") && matches_sink(FLASK_REDIRECT_LOCATION);
    let uses_flask_mail = source.contains("flask_mail") && matches_sink(FLASK_MAIL_LINK_ORIGIN);
    let uses_django_redirect = source.contains("django") && matches_sink(DJANGO_REDIRECT_LOCATION);
    let uses_pyramid = rules.iter().any(|rule| {
        rule.spec
            .takes_parameters_from(ParameterSource::PyramidRequest)
    }) && source.contains("pyramid");
    let scopes = has_module_rules
        .then(|| tree.root_node())
        .into_iter()
        .chain(python_functions(tree));
    for scope in scopes {
        let module = scope.kind() == "module";
        let body = if module {
            Some(scope)
        } else {
            scope.child_by_field_name("body")
        };
        let Some(body) = body else {
            continue;
        };
        let event = if module || entries.sam.is_empty() || !bindings.is_module_function(scope) {
            None
        } else {
            event_parameter(scope, source, entries.sam)
        };
        let pyramid = if uses_pyramid && !module {
            bindings.pyramid_requests(scope)
        } else {
            Vec::new()
        };
        let pyramid_names: Vec<_> = pyramid.iter().map(|(name, _)| *name).collect();
        let flask_view = if (uses_flask_html || uses_flask_redirect || uses_flask_mail) && !module {
            bindings.flask_view_registration(scope)
        } else {
            None
        };
        let mail_apps = if uses_flask_mail && flask_view.is_some() {
            bindings.flask_requesting_apps(scope)
        } else {
            Vec::new()
        };
        let sites = function_sites(
            body,
            &bindings,
            path,
            event.is_some(),
            ResponseSelection {
                flask_html: (uses_flask_html && flask_view.is_some()).then_some(scope),
                flask_redirect: uses_flask_redirect && flask_view.is_some(),
                django_redirect: uses_django_redirect && !module,
                mail_apps: &mail_apps,
            },
            outbound.filter(|_| !module),
            (!pyramid_names.is_empty()).then_some((scope, pyramid_names.as_slice())),
        );
        let mut relevant: Vec<_> = rules
            .iter()
            .filter(|rule| !module || rule.spec.matches_read(DYNAMIC_STRING_SOURCE))
            .filter(|rule| {
                sites.calls.iter().any(|call| rule.spec.matches_sink(call))
                    || sites
                        .effects
                        .iter()
                        .filter_map(|effect| effect.sink)
                        .any(|name| rule.spec.matches_sink(name))
            })
            .collect();
        if relevant.is_empty() {
            continue;
        }
        let flask = bindings.flask_route_parameters(scope);
        let django = if relevant.iter().any(|rule| {
            rule.spec
                .takes_parameters_from(ParameterSource::DjangoRequest)
        }) {
            django_parameters(&bindings, scope, source, path, entries.django)
        } else {
            Vec::new()
        };
        let django_names: Vec<_> = django.iter().map(|(name, _)| *name).collect();
        relevant.retain(|rule| {
            rule.spec.has_expression_sources()
                || (!flask.is_empty()
                    && rule.spec.takes_parameters_from(ParameterSource::FlaskRoute))
                || (event.is_some()
                    && rule
                        .spec
                        .takes_parameters_from(ParameterSource::AwsLambdaEvent))
                || (!django.is_empty()
                    && rule
                        .spec
                        .takes_parameters_from(ParameterSource::DjangoRequest))
                || (!pyramid.is_empty()
                    && rule
                        .spec
                        .takes_parameters_from(ParameterSource::PyramidRequest))
        });
        if relevant.is_empty() {
            continue;
        }
        let event_name = event.as_ref().map(|(name, _)| *name);
        let model_strings = relevant
            .iter()
            .any(|rule| rule.spec.matches_read(DYNAMIC_STRING_SOURCE));
        let generated_origin_apps = if flask_view.is_some()
            && relevant
                .iter()
                .any(|rule| rule.spec.matches_read(FLASK_GENERATED_ORIGIN))
        {
            bindings.flask_generated_origin_apps(scope)
        } else {
            Vec::new()
        };
        let model_host_header = !mail_apps.is_empty()
            && relevant
                .iter()
                .any(|rule| rule.spec.matches_read(FLASK_MAIL_HOST_HEADER));
        let lowered = lower::python::lower_function(
            source.as_bytes(),
            body,
            resolve,
            |call, target| bindings.model_call(call, target, event_name),
            &sites.effects,
            |expression| {
                if bindings.flask_generated_origin(expression, &generated_origin_apps) {
                    return Some(lower::python::ExpressionSource::Read(
                        FLASK_GENERATED_ORIGIN,
                    ));
                }
                if model_host_header && bindings.flask_mail_reads_host_header(expression) {
                    return Some(lower::python::ExpressionSource::Read(
                        FLASK_MAIL_HOST_HEADER,
                    ));
                }
                if !django_names.is_empty() {
                    if let Some(marker) =
                        bindings.django_request_input(expression, scope, &django_names)
                    {
                        return Some(lower::python::ExpressionSource::Parameter(marker));
                    }
                }
                if !pyramid_names.is_empty() {
                    if let Some(marker) =
                        bindings.pyramid_request_input(expression, scope, &pyramid_names)
                    {
                        return Some(lower::python::ExpressionSource::Parameter(marker));
                    }
                }
                if model_strings {
                    bindings
                        .expression_source(expression)
                        .map(lower::python::ExpressionSource::Read)
                } else {
                    None
                }
            },
        );
        if let Some(skipped) = lowered.unsupported {
            for rule in &relevant {
                coverage.push(AnalysisCoverageIssue {
                    analyzer: "dataflow".into(),
                    reason: "unsupported_python_flow".into(),
                    scope: if module { "file" } else { "function" }.into(),
                    path: Some(path.into()),
                    line: Some(skipped.line),
                    rule: Some(rule.id.clone()),
                    detail: format!(
                        "Python dataflow cannot analyze {} in this {}.",
                        skipped.syntax,
                        if module { "module" } else { "function" }
                    ),
                });
            }
        }
        let cfg = lowered.cfg;
        for rule in relevant {
            let mut parameters = Vec::new();
            let django_markers = if rule
                .spec
                .takes_parameters_from(ParameterSource::DjangoRequest)
            {
                django_names
                    .iter()
                    .map(|name| django_parameter_marker(name))
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            parameters.extend(django_markers.iter().map(String::as_str));
            let mut locations = Vec::new();
            if !django_markers.is_empty() {
                locations.extend(django.iter().map(|(_, evidence)| evidence.clone()));
            }
            let pyramid_markers = if rule
                .spec
                .takes_parameters_from(ParameterSource::PyramidRequest)
            {
                locations.extend(pyramid.iter().map(|(_, evidence)| Location {
                    path: path.into(),
                    range: LocationRange {
                        start_line: evidence.start_position().row as u32 + 1,
                        end_line: Some(evidence.end_position().row as u32 + 1),
                        ..Default::default()
                    },
                    snippet: "Pyramid request parameter or view registration".into(),
                    side: Side::New,
                }));
                pyramid_names
                    .iter()
                    .map(|name| pyramid_parameter_marker(name))
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            parameters.extend(pyramid_markers.iter().map(String::as_str));
            if rule.spec.takes_parameters_from(ParameterSource::FlaskRoute) {
                for &(name, decorator) in &flask {
                    parameters.push(name);
                    locations.push(Location {
                        path: path.into(),
                        range: LocationRange {
                            start_line: decorator.start_position().row as u32 + 1,
                            end_line: Some(decorator.end_position().row as u32 + 1),
                            ..Default::default()
                        },
                        snippet: "Flask route registration".into(),
                        side: Side::New,
                    });
                }
            }
            if let Some((name, configurations)) = event.as_ref().filter(|_| {
                rule.spec
                    .takes_parameters_from(ParameterSource::AwsLambdaEvent)
            }) {
                parameters.push(name);
                locations.extend(configurations.iter().cloned());
            }
            let unseeded = taint::check_python(&rule.spec, &cfg, &[]);
            let seeded;
            let hits = if parameters.is_empty() {
                &unseeded
            } else {
                seeded = taint::check_python(&rule.spec, &cfg, &parameters);
                &seeded
            };
            let file_evidence = if rule.id == "python-django-request-to-file-path" {
                sites.link_file_findings(hits)
            } else {
                FileFindingEvidence::default()
            };
            for hit in hits {
                if hit
                    .call_span
                    .is_some_and(|span| file_evidence.delivered.contains(&span))
                {
                    continue;
                }
                let mut finding = taint_finding(path, rule, hit);
                let mut related = Vec::new();
                if matches!(
                    hit.sink_call.as_str(),
                    FLASK_HTML_RESPONSE | FLASK_REDIRECT_LOCATION | FLASK_MAIL_LINK_ORIGIN
                ) {
                    if let Some(registration) = flask_view {
                        related.push(evidence_location(
                            path,
                            registration,
                            "Flask view registration",
                        ));
                    }
                }
                if !unseeded.contains(hit) {
                    related.extend(locations.iter().cloned());
                }
                if rule.spec.matches_read(FLASK_GENERATED_ORIGIN)
                    && hit.sink_call == FLASK_REDIRECT_LOCATION
                    && !generated_origin_apps.is_empty()
                {
                    let mut effects = sites.effects.iter().filter(|effect| {
                        effect.sink == Some(FLASK_REDIRECT_LOCATION)
                            && effect.operand.start_position().row as u32 + 1 == hit.source_line
                    });
                    if let Some((call, endpoints)) = effects
                        .next()
                        .filter(|_| effects.next().is_none())
                        .and_then(|effect| {
                            bindings.flask_generated_origin_evidence(
                                effect.operand,
                                &generated_origin_apps,
                            )
                        })
                    {
                        related.push(evidence_location(
                            path,
                            call,
                            "Flask generates this redirect URL",
                        ));
                        related.extend(endpoints.iter().map(|endpoint| {
                            evidence_location(
                                path,
                                *endpoint,
                                "Flask redirect destination endpoint",
                            )
                        }));
                    }
                }
                if let Some(span) = hit.call_span {
                    if rule.id == "python-django-request-to-sql-query" {
                        related.extend(sites.models.get(&span).cloned());
                    }
                    if rule.id == "python-dynamic-sql-query" {
                        related.extend(sites.legacy_sqlalchemy.get(&span).cloned());
                    }
                    if let Some(files) = file_evidence.by_open.get(&span) {
                        for location in files {
                            if !related.contains(location) {
                                related.push(location.clone());
                            }
                        }
                    }
                }
                related.extend(sites.effects.iter().filter_map(|effect| {
                    let call_line = effect.statement.start_position().row as u32 + 1;
                    let operand_line = effect.operand.start_position().row as u32 + 1;
                    (effect.statement.kind() == "call"
                        && effect.sink == Some(hit.sink_call.as_str())
                        && Some(call_span(effect.statement)) == hit.call_span
                        && operand_line != call_line)
                        .then(|| {
                            let label = match hit.sink_call.as_str() {
                                PYTHON_OUTBOUND_PATH => "Outbound path value",
                                FLASK_MAIL_LINK_ORIGIN => "Email link authority operand",
                                _ => "Outbound origin value",
                            };
                            evidence_location(path, effect.operand, label)
                        })
                }));
                related.extend(sites.effects.iter().filter_map(|effect| {
                    let line = effect.statement.start_position().row as u32 + 1;
                    (matches!(
                        effect.statement.kind(),
                        "return_statement" | "expression_statement"
                    ) && effect.sink == Some(hit.sink_call.as_str())
                        && effect.operand.start_position().row as u32 + 1 == hit.source_line
                        && line != hit.source_line)
                        .then(|| Location {
                            path: path.into(),
                            range: LocationRange {
                                start_line: line,
                                end_line: Some(effect.statement.end_position().row as u32 + 1),
                                ..Default::default()
                            },
                            snippet: if effect.statement.kind() == "return_statement" {
                                "Handler returns this response"
                            } else {
                                "Handler writes the response body"
                            }
                            .into(),
                            side: Side::New,
                        })
                }));
                if !related.is_empty() {
                    finding.related_locations = Some(related);
                }
                findings.push(finding);
            }
        }
    }
    (findings, coverage)
}

fn django_parameters<'file, 'tree>(
    bindings: &PythonBindings<'file, 'tree>,
    function: Node<'tree>,
    source: &'file str,
    path: &str,
    views: &[django::View],
) -> Vec<(&'file str, Location)> {
    let mut parameters: Vec<_> = bindings
        .django_annotated_requests(function)
        .into_iter()
        .map(|(name, annotation, _)| {
            (
                name,
                Location {
                    path: path.into(),
                    range: LocationRange {
                        start_line: annotation.start_position().row as u32 + 1,
                        end_line: Some(annotation.end_position().row as u32 + 1),
                        ..Default::default()
                    },
                    snippet: "Django request parameter annotation".into(),
                    side: Side::New,
                },
            )
        })
        .collect();
    let registered_parameter = || {
        if views.is_empty() || !bindings.is_module_function(function) {
            return None;
        }
        let name = function
            .child_by_field_name("name")?
            .utf8_text(source.as_bytes())
            .ok()?;
        let args = function.child_by_field_name("parameters")?;
        let mut cursor = args.walk();
        let first = args
            .named_children(&mut cursor)
            .find(|node| !node.is_extra())?;
        let parameter = parameter_name(first)?.utf8_text(source.as_bytes()).ok()?;
        Some((name, parameter))
    };
    if let Some((name, parameter)) = registered_parameter() {
        parameters.extend(
            views
                .iter()
                .filter(|view| view.function == name)
                .map(|view| (parameter, view.registration.clone())),
        );
    }
    parameters
}

fn event_parameter<'file>(
    function: Node<'_>,
    source: &'file str,
    handlers: &[sam::Handler],
) -> Option<(&'file str, Vec<Location>)> {
    if function.parent()?.kind() != "module"
        || function
            .children(&mut function.walk())
            .any(|node| node.kind() == "async")
    {
        return None;
    }
    let name = function
        .child_by_field_name("name")?
        .utf8_text(source.as_bytes())
        .ok()?;
    let configurations: Vec<_> = handlers
        .iter()
        .filter(|handler| handler.function == name)
        .map(|handler| handler.manifest.clone())
        .collect();
    if configurations.is_empty() {
        return None;
    }
    let params = function.child_by_field_name("parameters")?;
    let mut cursor = params.walk();
    let mut arguments = params
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra() && node.kind() != "positional_separator");
    let event = parameter_name(arguments.next()?)?
        .utf8_text(source.as_bytes())
        .ok()?;
    parameter_name(arguments.next()?)?;
    Some((event, configurations))
}

#[derive(Default)]
struct FunctionSites<'tree> {
    calls: Vec<String>,
    effects: Vec<lower::python::StatementEffect<'tree>>,
    models: HashMap<CallSpan, Location>,
    legacy_sqlalchemy: HashMap<CallSpan, Location>,
    file_responses: Vec<FileResponseSite>,
}

type CallSpan = (usize, usize);

struct FileResponseSite {
    response: CallSpan,
    open: CallSpan,
    evidence: Vec<Location>,
}

#[derive(Default)]
struct FileFindingEvidence {
    delivered: HashSet<CallSpan>,
    by_open: HashMap<CallSpan, Vec<Location>>,
}

impl FunctionSites<'_> {
    fn link_file_findings(&self, hits: &[taint::TaintHit]) -> FileFindingEvidence {
        let observed: HashSet<_> = hits.iter().filter_map(|hit| hit.call_span).collect();
        let mut links = FileFindingEvidence::default();
        for site in &self.file_responses {
            if observed.contains(&site.response) && observed.contains(&site.open) {
                links.delivered.insert(site.response);
                links
                    .by_open
                    .entry(site.open)
                    .or_default()
                    .extend(site.evidence.iter().cloned());
            }
        }
        links
    }
}

fn call_span(node: Node<'_>) -> CallSpan {
    (node.start_byte(), node.end_byte())
}

fn evidence_location(path: &str, site: Node<'_>, label: &str) -> Location {
    Location {
        path: path.into(),
        range: LocationRange {
            start_line: site.start_position().row as u32 + 1,
            end_line: Some(site.end_position().row as u32 + 1),
            ..Default::default()
        },
        snippet: label.into(),
        side: Side::New,
    }
}

struct ResponseSelection<'scope, 'tree> {
    flask_html: Option<Node<'tree>>,
    flask_redirect: bool,
    django_redirect: bool,
    mail_apps: &'scope [Node<'tree>],
}

fn function_sites<'tree>(
    body: Node<'tree>,
    bindings: &PythonBindings<'_, 'tree>,
    path: &str,
    lambda_handler: bool,
    responses: ResponseSelection<'_, 'tree>,
    outbound: Option<crate::analyzers::framework_checks::python::OutboundSelection>,
    pyramid: Option<(Node<'tree>, &[&str])>,
) -> FunctionSites<'tree> {
    let mut sites = FunctionSites::default();
    let mut pending = vec![body];
    while let Some(node) = pending.pop() {
        match node.kind() {
            "function_definition" | "class_definition" | "decorated_definition" | "lambda" => {
                continue
            }
            "call" => {
                if responses.mail_apps.len() == 1 {
                    sites
                        .effects
                        .extend(bindings.flask_mail_sinks(node, responses.mail_apps));
                }
                if let Some(selection) = outbound {
                    sites
                        .effects
                        .extend(bindings.outbound_effects(node, selection));
                }
                if let Some((callee, target)) = node
                    .child_by_field_name("function")
                    .and_then(|callee| bindings.resolve(callee).map(|target| (callee, target)))
                {
                    if matches!(
                        target.as_str(),
                        "django.db.models.query.QuerySet.raw"
                            | "django.db.models.query.QuerySet.extra"
                    ) {
                        if let Some(model) = bindings.django_sql_model(callee) {
                            sites.models.insert(call_span(node), model);
                        }
                    }
                    if let Some(manifest) = bindings.sqlalchemy_legacy_evidence(callee, &target) {
                        sites.legacy_sqlalchemy.insert(call_span(node), manifest);
                    }
                    if let Some((open, declarations)) = bindings.django_file_origin(node, &target) {
                        let evidence =
                            std::iter::once(evidence_location(
                                path,
                                node,
                                "Django FileResponse consumes this opened file",
                            ))
                            .chain(declarations.into_iter().map(|binding| {
                                evidence_location(path, binding, "File stream binding")
                            }))
                            .collect();
                        sites.file_responses.push(FileResponseSite {
                            response: call_span(node),
                            open: call_span(open),
                            evidence,
                        });
                    }
                    sites.calls.push(target);
                }
            }
            "return_statement" => {
                if lambda_handler {
                    sites.effects.extend(bindings.proxy_response_sinks(node));
                }
                if let Some(view) = responses.flask_html {
                    sites
                        .effects
                        .extend(bindings.flask_response_sinks(node, view));
                }
                if responses.flask_redirect {
                    sites
                        .effects
                        .extend(bindings.redirect_response_sinks(node, true));
                }
                if responses.django_redirect {
                    sites
                        .effects
                        .extend(bindings.redirect_response_sinks(node, false));
                }
            }
            "expression_statement" => {
                if let Some((function, requests)) = pyramid {
                    sites
                        .effects
                        .extend(bindings.pyramid_response_write(node, function, requests));
                }
            }
            _ => {}
        }
        pending.extend(node.named_children(&mut node.walk()));
    }
    sites
}
