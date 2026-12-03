use std::collections::{BTreeMap, BTreeSet};

use autoreview_dataflow::{
    lower::ruby::{self, TEMPORARY_PREFIX},
    taint::{self, ParameterSource},
};
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue};
use tree_sitter::{Node, Tree};

use super::{dsl::taint_finding, sam::Handler, taint_rules::TaintRuleDef};

mod rails;
pub(in crate::analyzers) use rails::RequestSources;

pub(super) fn run(
    path: &str,
    source: &str,
    tree: &Tree,
    rules: &[TaintRuleDef],
    handlers: &[Handler],
    selected: &[ParameterSource],
) -> (Vec<AgentFinding>, Vec<AnalysisCoverageIssue>) {
    let rules: Vec<_> = rules
        .iter()
        .filter(|rule| rule.language == "Ruby")
        .filter(|rule| {
            selected.is_empty()
                || selected
                    .iter()
                    .any(|source| rule.spec.takes_parameters_from(*source))
        })
        .collect();
    let mut findings = Vec::new();
    let mut coverage = Vec::new();
    let root = tree.root_node();
    let mut methods = BTreeMap::<String, Vec<Node<'_>>>::new();
    declarations(root, "", source, &mut methods);
    let shadowed = assigned_constants(root, source);
    for (name, definitions) in methods {
        let deployments: Vec<_> = handlers
            .iter()
            .filter(|handler| handler.function == name)
            .map(|handler| handler.manifest.clone())
            .collect();
        let [method] = definitions.as_slice() else {
            if !deployments.is_empty() {
                coverage.push(coverage_issue(
                    path,
                    definitions[0],
                    None,
                    "Multiple Ruby declarations match the configured AWS Lambda handler.".into(),
                ));
            }
            continue;
        };
        let event = !deployments.is_empty() && has_event_parameter(*method, source);
        let Some(body) = method.child_by_field_name("body") else {
            continue;
        };
        let rails = rails::RequestSources::for_method(path, *method, source);
        let resolve = |receiver, method| {
            rails
                .as_ref()
                .and_then(|rails| {
                    rails
                        .controller_call(receiver, method)
                        .or_else(|| rails.reflection_call(receiver, method))
                })
                .or_else(|| resolve(receiver, method, source, &shadowed))
        };
        let calls = sink_candidates(body, resolve);
        let applicable: Vec<_> = rules
            .iter()
            .copied()
            .filter(|rule| {
                calls.iter().any(|call| rule.spec.matches_sink(call))
                    && (rule.spec.has_call_sources()
                        || rails
                            .as_ref()
                            .is_some_and(|sources| sources.applies(&rule.spec))
                        || (event
                            && rule
                                .spec
                                .takes_parameters_from(ParameterSource::AwsLambdaEvent)))
            })
            .collect();
        if applicable.is_empty() {
            continue;
        }
        let lowered = ruby::lower_function(source.as_bytes(), body, resolve, |node| {
            rails.as_ref().and_then(|sources| sources.marker(node))
        });
        for rule in applicable {
            coverage.extend(lowered.unsupported.iter().map(|unsupported| {
                let mut issue = coverage_issue(
                    path,
                    *method,
                    Some(&rule.id),
                    format!(
                        "Ruby dataflow cannot analyze {} on this path.",
                        unsupported.syntax
                    ),
                );
                issue.line = Some(unsupported.line);
                issue
            }));
            let seeded = event
                && rule
                    .spec
                    .takes_parameters_from(ParameterSource::AwsLambdaEvent);
            let parameters = if seeded { &["event"][..] } else { &[] };
            let unseeded = (seeded && rule.spec.has_expression_sources()).then(|| {
                taint::check_with_parameters(&rule.spec, &lowered.cfg, &[], TEMPORARY_PREFIX)
            });
            let hits = taint::check_with_parameters(
                &rule.spec,
                &lowered.cfg,
                parameters,
                TEMPORARY_PREFIX,
            );
            for hit in &hits {
                let mut finding = taint_finding(path, rule, hit);
                if seeded && unseeded.as_ref().is_none_or(|hits| !hits.contains(hit)) {
                    finding.related_locations = Some(deployments.clone());
                }
                findings.push(finding);
            }
        }
    }
    (findings, coverage)
}

fn declarations<'a>(
    container: Node<'a>,
    namespace: &str,
    source: &str,
    methods: &mut BTreeMap<String, Vec<Node<'a>>>,
) {
    for node in children(container) {
        match node.kind() {
            "class" | "module" => {
                let Some(name) = node.child_by_field_name("name") else {
                    continue;
                };
                let Some(name) = constant_name(name, source) else {
                    continue;
                };
                let scope = if let Some(absolute) = name.strip_prefix("::") {
                    absolute.to_owned()
                } else if namespace.is_empty() {
                    name.to_owned()
                } else {
                    format!("{namespace}::{name}")
                };
                if let Some(body) = node.child_by_field_name("body") {
                    declarations(body, &scope, source, methods);
                }
            }
            "method" => {
                if let Some(name) = name(node, source) {
                    let key = if namespace.is_empty() {
                        name.into()
                    } else {
                        format!("{namespace}#{name}")
                    };
                    methods.entry(key).or_default().push(node);
                }
            }
            "singleton_method" if !namespace.is_empty() => {
                let object = node.child_by_field_name("object");
                if object.is_some_and(|object| object.kind() == "self") {
                    if let Some(name) = name(node, source) {
                        methods
                            .entry(format!("{namespace}.{name}"))
                            .or_default()
                            .push(node);
                    }
                }
            }
            _ => {}
        }
    }
}

fn sink_candidates<'a>(
    body: Node<'a>,
    resolve: impl Fn(Option<Node<'a>>, Node<'a>) -> Option<String>,
) -> BTreeSet<String> {
    let mut calls = BTreeSet::new();
    let mut pending = vec![body];
    while let Some(node) = pending.pop() {
        match node.kind() {
            "class" | "module" | "method" | "singleton_method" => continue,
            "call" => calls.extend(
                node.child_by_field_name("method")
                    .and_then(|method| resolve(node.child_by_field_name("receiver"), method)),
            ),
            _ => {}
        }
        pending.extend(children(node));
    }
    calls
}

fn has_event_parameter(method: Node<'_>, source: &str) -> bool {
    method
        .child_by_field_name("parameters")
        .is_some_and(|params| {
            children(params).any(|parameter| {
                parameter.kind() == "keyword_parameter" && name(parameter, source) == Some("event")
            })
        })
}

fn name<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    node.child_by_field_name("name")?
        .utf8_text(source.as_bytes())
        .ok()
}

fn resolve(
    receiver: Option<Node<'_>>,
    method: Node<'_>,
    source: &str,
    shadowed: &BTreeSet<&str>,
) -> Option<String> {
    let method = method.utf8_text(source.as_bytes()).ok()?;
    let Some(receiver) = receiver else {
        return Some(method.into());
    };
    let name = constant_name(receiver, source)?;
    let name = name.strip_prefix("::").unwrap_or(name);
    let root = name.split("::").next()?;
    if shadowed.contains(root) {
        return None;
    }
    Some(format!("{name}.{method}"))
}

fn constant_name<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    matches!(node.kind(), "constant" | "scope_resolution")
        .then(|| node.utf8_text(source.as_bytes()).ok())
        .flatten()
        .filter(|name| {
            name.strip_prefix("::")
                .unwrap_or(name)
                .split("::")
                .all(|part| {
                    part.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
                        && part
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                })
        })
}

fn assigned_constants<'a>(root: Node<'_>, source: &'a str) -> BTreeSet<&'a str> {
    let mut found = BTreeSet::new();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        let field = match node.kind() {
            "class" | "module" => Some("name"),
            "assignment" | "operator_assignment" => Some("left"),
            _ => None,
        };
        if let Some(name) = field
            .and_then(|field| node.child_by_field_name(field))
            .and_then(|node| constant_name(node, source))
        {
            found.insert(name.rsplit("::").next().unwrap_or(name));
        }
        pending.extend(children(node));
    }
    found
}

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|node| !node.is_extra())
        .collect::<Vec<_>>()
        .into_iter()
}

fn coverage_issue(
    path: &str,
    node: Node<'_>,
    rule: Option<&str>,
    detail: String,
) -> AnalysisCoverageIssue {
    AnalysisCoverageIssue {
        analyzer: "dataflow".into(),
        reason: "unsupported_ruby_flow".into(),
        scope: "function".into(),
        path: Some(path.into()),
        line: Some(node.start_position().row as u32 + 1),
        rule: rule.map(str::to_owned),
        detail,
    }
}
