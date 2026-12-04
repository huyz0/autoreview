use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use serde::Deserialize;

use super::{comparable, Site, Span, Violation};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Jvm {
    methods: Option<Vec<Method>>,
    invocations: Option<Vec<Invocation>>,
    writes: Option<Vec<Write>>,
    injection_sites: Option<Vec<Injection>>,
    pub routes: Option<Routes>,
}

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
enum Advice {
    Transaction,
    MethodSecurity,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Dispatch {
    SelfCall,
    ThroughProxy,
    Other,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Interception {
    Proxy,
    Weaving,
    Unadvised,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Method {
    id: String,
    bean: String,
    at: Span,
    advice: BTreeSet<Advice>,
    interception: Interception,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Invocation {
    site: Site,
    caller: String,
    callee: String,
    dispatch: Dispatch,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Write {
    site: Site,
    effective_transaction: EffectiveTransaction,
    expected_manager: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EffectiveTransaction {
    manager: String,
    read_only: bool,
    at: Span,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Injection {
    site: Site,
    optional: bool,
    multiple: bool,
    candidates_complete: bool,
    candidates: Vec<BeanCandidate>,
    selected: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BeanCandidate {
    id: String,
    primary: bool,
    fallback: bool,
}

impl Jvm {
    pub(super) fn has_complete_chains(&self) -> bool {
        self.routes
            .as_ref()
            .is_some_and(|routes| routes.chains_complete)
    }

    pub(super) fn violations(
        &self,
        prior: &Self,
        missing: &mut Vec<&'static str>,
    ) -> Result<Vec<Violation<'_>>> {
        let mut findings = Vec::new();
        let mut methods = BTreeMap::new();
        let method_facts = comparable(&self.methods, &prior.methods, "jvm.methods", missing);
        let invocation_facts = comparable(
            &self.invocations,
            &prior.invocations,
            "jvm.invocations",
            missing,
        );
        for method in method_facts.into_iter().flatten() {
            anyhow::ensure!(
                methods.insert(&method.id, method).is_none(),
                "duplicate typed Spring method ID"
            );
        }
        for invocation in invocation_facts.into_iter().flatten() {
            let (Some(from), Some(target)) = (
                methods.get(&invocation.caller),
                methods.get(&invocation.callee),
            ) else {
                continue;
            };
            if invocation.dispatch != Dispatch::SelfCall
                || from.bean != target.bean
                || target.interception != Interception::Proxy
            {
                continue;
            }
            for advice in &target.advice {
                let mut issue = match advice {
                    Advice::Transaction => invocation.site.violation(
                        "spring-transactional-self-invocation",
                        "correctness",
                        "This typed same-bean call bypasses proxy-based transaction advice.",
                    ),
                    Advice::MethodSecurity => invocation.site.violation(
                        "spring-method-security-guard-bypassed",
                        "security",
                        "This typed same-bean call bypasses proxy-based method security.",
                    ),
                };
                issue.related = Some(&target.at);
                findings.push(issue);
            }
        }
        for write in comparable(&self.writes, &prior.writes, "jvm.writes", missing)
            .into_iter()
            .flatten()
        {
            let tx = &write.effective_transaction;
            if tx.read_only {
                let mut issue = write.site.violation(
                    "spring-write-in-read-only-transaction",
                    "correctness",
                    "This repository write occurs in a resolved read-only transaction.",
                );
                issue.related = Some(&tx.at);
                findings.push(issue);
            }
            if write
                .expected_manager
                .as_ref()
                .is_some_and(|expected| expected != &tx.manager)
            {
                let mut issue = write.site.violation("spring-transaction-manager-mismatch", "correctness",
                    "The active transaction manager differs from the manager resolved for this write.");
                issue.related = Some(&tx.at);
                findings.push(issue);
            }
        }
        for injection in comparable(
            &self.injection_sites,
            &prior.injection_sites,
            "jvm.injectionSites",
            missing,
        )
        .into_iter()
        .flatten()
        {
            if !injection.candidates_complete || injection.multiple {
                continue;
            }
            if injection.candidates.is_empty() && !injection.optional {
                findings.push(injection.site.violation("spring-required-bean-missing", "correctness",
                    "The resolved application context has no candidate for this required injection."));
            } else if injection.ambiguous() {
                findings.push(injection.site.violation("spring-ambiguous-bean", "correctness",
                    "The resolved application context has multiple candidates without a unique selection."));
            }
        }
        if let Some(routes) = comparable(&self.routes, &prior.routes, "jvm.routes", missing) {
            findings.extend(routes.violations());
        }
        Ok(findings)
    }
}

impl Injection {
    fn ambiguous(&self) -> bool {
        if self.candidates.len() < 2
            || self.selected.as_ref().is_some_and(|selected| {
                self.candidates
                    .iter()
                    .any(|candidate| &candidate.id == selected)
            })
        {
            return false;
        }
        let primary = self
            .candidates
            .iter()
            .filter(|candidate| candidate.primary)
            .count();
        primary > 1
            || (primary == 0
                && self
                    .candidates
                    .iter()
                    .filter(|candidate| !candidate.fallback)
                    .count()
                    != 1)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Routes {
    pub chains_complete: bool,
    routes: Vec<Route>,
    chains: Vec<Chain>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Route {
    site: Site,
    path: String,
    method: String,
    #[serde(default)]
    required_variables: BTreeSet<String>,
    #[serde(default)]
    protected_by_policy: bool,
    #[serde(default)]
    browser_facing: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Chain {
    at: Span,
    order: i32,
    selector: Predicate,
    rules: Vec<AccessRule>,
    credential_mode: Option<Credentials>,
    csrf_enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Credentials {
    BrowserSession,
    BearerOnly,
    Other,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Access {
    Public,
    Authenticated,
    Denied,
    Custom,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AccessRule {
    at: Span,
    selector: Predicate,
    access: Access,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum Predicate {
    Any,
    Exact {
        path: String,
        method: Option<String>,
    },
    Prefix {
        path: String,
        method: Option<String>,
    },
    Custom,
}

impl Routes {
    fn violations(&self) -> Vec<Violation<'_>> {
        let mut result = Vec::new();
        let mut chains: Vec<_> = self.chains.iter().collect();
        chains.sort_by_key(|chain| chain.order);
        for route in &self.routes {
            let Some(variables) = variables(&route.path) else {
                continue;
            };
            if !route.required_variables.is_subset(&variables) {
                result.push(route.site.violation(
                    "spring-path-variable-mismatch",
                    "correctness",
                    "A required path variable is absent from the resolved route template.",
                ));
            }
            if !self.chains_complete || !variables.is_empty() {
                continue;
            }
            match find_chain(&chains, route) {
                Some(None) if route.protected_by_policy => result.push(route.site.violation(
                    "spring-route-security-chain-gap",
                    "security",
                    "No resolved security filter chain covers this policy-protected route.",
                )),
                Some(Some(chain)) => {
                    if route.protected_by_policy {
                        if let Some(access) = match_access(&chain.rules, route)
                            .filter(|rule| rule.access == Access::Public)
                        {
                            let mut issue = route.site.violation("spring-route-auth-policy-regression", "security",
                                "The first matching authorization rule permits public access to a policy-protected route.");
                            issue.related = Some(&access.at);
                            result.push(issue);
                        }
                    }
                    if route.browser_facing
                        && matches!(chain.credential_mode, Some(Credentials::BrowserSession))
                        && chain.csrf_enabled == Some(false)
                        && matches!(route.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
                        && matches!(
                            match_access(&chain.rules, route).map(|rule| &rule.access),
                            Some(Access::Public | Access::Authenticated)
                        )
                    {
                        let mut issue = route.site.violation("spring-session-route-with-csrf-disabled", "security",
                            "The applicable security chain disables CSRF protection for this browser-session write route.");
                        issue.related = Some(&chain.at);
                        result.push(issue);
                    }
                }
                _ => {}
            }
        }
        result
    }
}

fn variables(path: &str) -> Option<BTreeSet<String>> {
    if !path.starts_with('/') || path.contains(['$', '*']) {
        return None;
    }
    let mut result = BTreeSet::new();
    let mut remainder = path;
    while let Some((_, next)) = remainder.split_once('{') {
        let (name, after) = next.split_once('}')?;
        if name.is_empty() || name.contains(['{', ':']) {
            return None;
        }
        result.insert(name.to_owned());
        remainder = after;
    }
    Some(result)
}

fn find_chain<'a>(chains: &[&'a Chain], route: &Route) -> Option<Option<&'a Chain>> {
    for (index, chain) in chains.iter().enumerate() {
        match chain.selector.matches(route)? {
            false => {}
            true => {
                if chains[index + 1..]
                    .iter()
                    .take_while(|other| other.order == chain.order)
                    .any(|other| other.selector.matches(route) != Some(false))
                {
                    return None;
                }
                return Some(Some(chain));
            }
        }
    }
    Some(None)
}

fn match_access<'a>(rules: &'a [AccessRule], route: &Route) -> Option<&'a AccessRule> {
    for rule in rules {
        if rule.selector.matches(route)? {
            return Some(rule);
        }
    }
    None
}

impl Predicate {
    fn matches(&self, route: &Route) -> Option<bool> {
        let same_method =
            |method: &Option<String>| method.as_ref().is_none_or(|method| method == &route.method);
        match self {
            Self::Any => Some(true),
            Self::Exact { path, method } => Some(same_method(method) && path == &route.path),
            Self::Prefix { path, method } => Some(
                same_method(method)
                    && (path == "/"
                        || path == &route.path
                        || route
                            .path
                            .strip_prefix(path)
                            .is_some_and(|suffix| suffix.starts_with('/'))),
            ),
            Self::Custom => None,
        }
    }
}
