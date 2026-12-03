use std::{collections::BTreeSet, path::Path};

use autoreview_langsupport::Language;
use autoreview_schema::artifact_config::{PyramidCookieCheck as Check, PyramidCookieScope};
use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::super::super::super::artifact_policy::Rule;
use super::super::super::web::scoped_policy::{self, Scope};
use super::super::arguments::{argument_at, call_arguments, plain_string, static_value, Argument};
use super::super::compatibility::imported;
use super::super::{descendants, location, scopes, text, unparenthesized, PythonBindings};
use super::{requests, response_owner};

pub(in crate::analyzers) const COOKIE_POLICY: Rule = Rule {
    id: "python-pyramid-cookie-policy",
    category: "security",
    subcategory: "authentication.session",
    tool: "autoreview-pyramid-cookies",
    title: "Pyramid cookie does not meet the repository policy",
    reference: "https://docs.pylonsproject.org/projects/pyramid/en/latest/api/response.html",
    enabled_by: "artifactChecks.pyramidCookies",
};

pub fn run_pyramid_cookie_policy(
    root: &Path,
    changed: &[String],
    configs: &[PyramidCookieScope],
) -> anyhow::Result<Vec<AgentFinding>> {
    scoped_policy::run_for(
        root,
        changed,
        configs.iter().map(|scope| Scope::new(&scope.paths, scope)),
        |language| language == Language::Python,
        |path, source, tree, policies| {
            if path.ends_with(".pyi") || !source.contains("pyramid") && !source.contains("webob") {
                return Vec::new();
            }
            let checks: BTreeSet<_> = policies
                .iter()
                .filter(|policy| policy.matches(path))
                .flat_map(|policy| policy.config.checks.iter().copied())
                .collect();
            inspect(root, path, source, tree, &checks)
        },
    )
}

fn inspect(
    root: &Path,
    path: &str,
    source: &str,
    tree: Node<'_>,
    checks: &BTreeSet<Check>,
) -> Vec<AgentFinding> {
    let file = PythonBindings::new(tree, source, root, path);
    let mut findings = Vec::new();
    for call in descendants(tree).filter(|node| node.kind() == "call") {
        let Some(callee) = call.child_by_field_name("function").map(unparenthesized) else {
            continue;
        };
        if callee.kind() == "attribute"
            && callee
                .child_by_field_name("attribute")
                .is_some_and(|attribute| text(attribute, source) == "set_cookie")
            && callee
                .child_by_field_name("object")
                .is_some_and(|object| is_response(&file, object))
        {
            response_cookie(&file, call, checks, &mut findings);
        } else if checks.contains(&Check::AuthTktSameSite) {
            ticket_cookie(&file, call, callee, &mut findings);
        }
    }
    findings
}

fn is_response<'tree>(file: &PythonBindings<'_, 'tree>, object: Node<'tree>) -> bool {
    if let Some((origin, _)) = file.bindings.call_origin(object) {
        return origin
            .child_by_field_name("function")
            .and_then(|function| imported(file, function))
            .is_some_and(|target| {
                matches!(
                    target.as_str(),
                    "pyramid.response.Response"
                        | "pyramid.request.Response"
                        | "webob.Response"
                        | "webob.response.Response"
                        | "pyramid.httpexceptions.HTTPResponse"
                        | "pyramid.httpexceptions.HTTPFound"
                        | "pyramid.httpexceptions.HTTPSeeOther"
                        | "pyramid.httpexceptions.HTTPBadRequest"
                        | "pyramid.httpexceptions.HTTPUnauthorized"
                        | "pyramid.httpexceptions.HTTPForbidden"
                        | "pyramid.httpexceptions.HTTPTemporaryRedirect"
                        | "pyramid.httpexceptions.HTTPPermanentRedirect"
                )
            });
    }
    let Some((_, super::super::Scope::Function(function))) = scopes(object).next() else {
        return false;
    };
    let Some(receiver) = response_owner(file, object, function) else {
        return false;
    };
    requests(file, function)
        .iter()
        .any(|(name, _)| *name == receiver)
}

fn response_cookie<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    checks: &BTreeSet<Check>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some((positionals, _)) = call_arguments(file.source, call) else {
        return;
    };
    if !matches!(
        argument_at(call, 0, "name", file.source),
        Some(Argument::Value(_))
    ) || matches!(
        argument_at(call, 1, "value", file.source),
        Some(Argument::Value(value)) if static_value(&file.bindings, value).0.kind() == "none"
    ) {
        return;
    }
    for (check, index, field) in [
        (Check::Secure, 5, "secure"),
        (Check::HttpOnly, 6, "httponly"),
        (Check::SameSite, usize::MAX, "samesite"),
    ] {
        if !checks.contains(&check) || check == Check::SameSite && positionals.len() >= 10 {
            continue;
        }
        let site = match argument_at(call, index, field, file.source) {
            Some(Argument::Omitted) => call,
            Some(Argument::Value(argument)) => {
                let value = static_value(&file.bindings, argument).0;
                if check == Check::SameSite && unsafe_samesite(value, file.source)
                    || check != Check::SameSite && value.kind() == "false"
                {
                    argument
                } else {
                    continue;
                }
            }
            None => continue,
        };
        let message = if check == Check::SameSite {
            "Set samesite to Lax or Strict for this scoped response cookie.".into()
        } else {
            format!("Set {field}=True for this scoped response cookie.")
        };
        findings.push(finding(file, site, field, message));
    }
}

fn ticket_cookie<'tree>(
    file: &PythonBindings<'_, 'tree>,
    call: Node<'tree>,
    callee: Node<'tree>,
    findings: &mut Vec<AgentFinding>,
) {
    let position = match imported(file, callee).as_deref() {
        Some("pyramid.authentication.AuthTktAuthenticationPolicy") => 15,
        Some("pyramid.authentication.AuthTktCookieHelper") => 13,
        _ => return,
    };
    if !matches!(
        argument_at(call, 0, "secret", file.source),
        Some(Argument::Value(_))
    ) {
        return;
    }
    let Some(Argument::Value(argument)) = argument_at(call, position, "samesite", file.source)
    else {
        return;
    };
    if unsafe_samesite(static_value(&file.bindings, argument).0, file.source) {
        findings.push(finding(
            file,
            argument,
            "auth ticket samesite",
            "Set samesite to Lax or Strict for this scoped authentication ticket.".into(),
        ));
    }
}

fn unsafe_samesite(value: Node<'_>, source: &str) -> bool {
    value.kind() == "none"
        || plain_string(value, source).is_some_and(|setting| {
            !setting.eq_ignore_ascii_case("lax") && !setting.eq_ignore_ascii_case("strict")
        })
}

fn finding(
    file: &PythonBindings<'_, '_>,
    site: Node<'_>,
    flag: &str,
    message: String,
) -> AgentFinding {
    let range = location(file.path, site, file.source).range;
    COOKIE_POLICY.finding(file.path, range, &format!("Pyramid cookie {flag}"), message)
}
