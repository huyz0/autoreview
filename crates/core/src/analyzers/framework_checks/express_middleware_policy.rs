use std::path::Path;

use autoreview_langsupport::Language;
use autoreview_schema::{
    artifact_config::ExpressMiddlewareScope, AgentFinding, AnalysisCoverageIssue,
};
use tree_sitter::Node;

use super::ai_output_budget::node_receiver_origin;
use super::web::{
    express::router_initializer,
    node_calls::{literal_property, string_literal, unparenthesized, BindingWrites, NodeCalls},
};
use super::{children, descendants, location, run_sources, Rule};
use crate::analyzers::artifact_policy::compile_policy_paths;

pub(super) const SETTING: &str = "artifactChecks.expressMiddlewarePolicies";

pub(super) const DIRECTORY: Rule = Rule {
    id: "express-unapproved-directory-listing",
    category: "security",
    subcategories: &["filesystem.path-handling"],
    title: "Express mounts a directory listing outside the approved policy",
    message: "Serve approved public directories only through the listing middleware.",
    reference: "https://www.npmjs.com/package/serve-index",
};

pub(super) const REVOCATION: Rule = Rule {
    id: "express-jwt-revocation-required",
    category: "security",
    subcategories: &["authentication.jwt"],
    title: "Selected Express JWT middleware lacks a revocation callback",
    message: "Configure the required isRevoked callback for this Express mount.",
    reference: "https://github.com/auth0/express-jwt#revoked-tokens",
};

pub(super) fn checks_rule(id: &str) -> bool {
    id == DIRECTORY.id || id == REVOCATION.id
}

pub(super) fn run(
    root: &Path,
    paths: &[String],
    scopes: &[ExpressMiddlewareScope],
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let compiled: Vec<_> = scopes
        .iter()
        .filter(|scope| {
            scope.approved_directory_listings.is_some() || !scope.jwt_revocation_mounts.is_empty()
        })
        .filter_map(|scope| match compile_policy_paths(&scope.paths) {
            Ok(matcher) => Some((matcher, scope)),
            Err(error) => {
                for (rule, enabled) in [
                    (DIRECTORY, scope.approved_directory_listings.is_some()),
                    (REVOCATION, !scope.jwt_revocation_mounts.is_empty()),
                ] {
                    if enabled {
                        coverage.push(AnalysisCoverageIssue {
                            analyzer: "autoreview-frameworks".into(),
                            reason: "invalid_policy_glob".into(),
                            scope: "rule".into(),
                            path: Some(".autoreview/config.yaml".into()),
                            line: None,
                            rule: Some(rule.id.into()),
                            detail: format!("{SETTING} contains an invalid path glob ({error})."),
                        });
                    }
                }
                None
            }
        })
        .collect();
    let selected: Vec<_> = paths
        .iter()
        .filter(|path| compiled.iter().any(|(matcher, _)| matcher.is_match(path)))
        .cloned()
        .collect();
    run_sources(
        root,
        &selected,
        |lang| {
            matches!(
                lang,
                Language::JavaScript | Language::TypeScript | Language::Tsx
            )
        },
        |path, source, tree, _| {
            let applicable: Vec<_> = compiled
                .iter()
                .filter_map(|(matcher, scope)| matcher.is_match(path).then_some(*scope))
                .collect();
            inspect(path, source, tree, &applicable)
        },
    )
}

fn inspect(
    path: &str,
    source: &str,
    root: Node<'_>,
    scopes: &[&ExpressMiddlewareScope],
) -> Vec<AgentFinding> {
    if root.has_error()
        || !source.contains("express")
        || !(source.contains("serve-index") || source.contains("express-jwt"))
    {
        return Vec::new();
    }
    let calls = NodeCalls::new(root, source);
    let writes = BindingWrites::new(root, &calls, &["express", "serve-index", "express-jwt"]);
    let mut findings = Vec::new();
    for registration in descendants(root).filter(|node| node.kind() == "call_expression") {
        let Some((method, mount, middleware)) =
            registration_parts(registration, source, &calls, &writes)
        else {
            continue;
        };
        for arg in middleware {
            let Some(factory) = middleware_factory(arg, &calls, &writes) else {
                continue;
            };
            let Some((module, member)) =
                calls.stable_api_method(factory, &["serve-index", "express-jwt"], &writes)
            else {
                continue;
            };
            let rule = match (module, member) {
                ("serve-index", "default") if method == "use" => {
                    let Some(directory) = super::web::first_argument(factory)
                        .and_then(|value| calls.string_value(value, &writes))
                        .and_then(|node| string_literal(node, source))
                    else {
                        continue;
                    };
                    let mut allowed = scopes
                        .iter()
                        .filter_map(|scope| scope.approved_directory_listings.as_ref())
                        .peekable();
                    (allowed.peek().is_some()
                        && !allowed
                            .flatten()
                            .any(|entry| entry.mount == mount && entry.directory == directory))
                    .then_some(&DIRECTORY)
                }
                ("express-jwt", "default" | "expressjwt") => {
                    let required = scopes
                        .iter()
                        .any(|scope| scope.jwt_revocation_mounts.iter().any(|path| path == mount));
                    (required && omitted_revocation(factory, source, &calls) == Some(true))
                        .then_some(&REVOCATION)
                }
                _ => None,
            };
            if let Some(rule) = rule {
                let mut location = location(path, arg, source);
                location.snippet = format!("Express middleware mounted at {mount}");
                findings.push(rule.finding(location, Vec::new()));
            }
        }
    }
    findings
}

fn registration_parts<'tree, 'source>(
    registration: Node<'tree>,
    source: &'source str,
    calls: &NodeCalls<'tree, 'source>,
    writes: &BindingWrites<'_>,
) -> Option<(&'source str, &'source str, Vec<Node<'tree>>)> {
    let (_, method) = calls.member(registration.child_by_field_name("function")?)?;
    if !matches!(
        method,
        "use" | "all" | "get" | "post" | "put" | "patch" | "delete" | "head" | "options"
    ) {
        return None;
    }
    let initializer = node_receiver_origin(&[method], calls, writes, registration, |_| false)?;
    if !calls.stable_default_call(initializer, "express", writes)
        && !router_initializer(initializer, calls, writes)
    {
        return None;
    }
    let mut args =
        children(registration.child_by_field_name("arguments")?).filter(|node| !node.is_extra());
    let first = args.next()?;
    let (mount, middleware) = if let Some(mount) = string_literal(first, source) {
        let args: Vec<_> = args.collect();
        if mount.is_empty() || !mount.starts_with('/') {
            return None;
        }
        (mount, args)
    } else if method == "use" && args.next().is_none() {
        ("/", vec![first])
    } else {
        return None;
    };
    (!middleware.iter().any(|arg| arg.kind() == "spread_element"))
        .then_some((method, mount, middleware))
}

fn middleware_factory<'tree>(
    argument: Node<'tree>,
    calls: &NodeCalls<'tree, '_>,
    writes: &BindingWrites<'_>,
) -> Option<Node<'tree>> {
    let mut argument = unparenthesized(argument)?;
    for _ in 0..8 {
        match argument.kind() {
            "call_expression" => return Some(argument),
            "identifier" => {
                argument = unparenthesized(calls.stable_initializer(argument, writes)?)?
            }
            _ => return None,
        }
    }
    None
}

fn omitted_revocation<'tree>(
    factory: Node<'tree>,
    source: &str,
    calls: &NodeCalls<'tree, '_>,
) -> Option<bool> {
    let value = unparenthesized(super::web::first_argument(factory)?)?;
    let options = if value.kind() == "identifier" {
        calls.single_use_const_initializer(value)?
    } else {
        value
    };
    if options.kind() == "object" {
        return Some(
            literal_property(options, "isRevoked", source)?
                .is_none_or(|callback| callback.kind() == "null"),
        );
    }
    if options.kind() != "call_expression" {
        return None;
    }
    let (owner, member) = calls.member(options.child_by_field_name("function")?)?;
    if member != "assign" || super::text(owner, source) != "Object" || !calls.unshadowed(owner) {
        return None;
    }
    let args: Vec<_> = children(options.child_by_field_name("arguments")?)
        .filter(|node| !node.is_extra())
        .collect();
    if args.is_empty() || args.iter().any(|node| node.kind() != "object") {
        return None;
    }
    for object in args.into_iter().rev() {
        if let Some(callback) = literal_property(object, "isRevoked", source)? {
            return Some(callback.kind() == "null");
        }
    }
    Some(true)
}
