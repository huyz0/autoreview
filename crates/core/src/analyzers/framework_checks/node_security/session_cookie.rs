use autoreview_schema::{
    artifact_config::ExpressSessionCookieScope, AgentFinding, AnalysisCoverageIssue, Severity,
};
use globset::GlobSet;

use super::{
    argument, literal_property, location, resolve_scalar, string_literal, text, unescaped_options,
    BindingWrites, CallSite, Node, NodeCalls, Rule,
};
use crate::analyzers::artifact_policy::compile_policy_paths;

pub(in crate::analyzers::framework_checks) const NAME: Rule = Rule {
    id: "express-session-cookie-name-policy",
    title: "Express session cookie name differs from the selected policy",
    message: "Use the configured session cookie name for this deployment scope so applications can keep their session cookies distinct.",
    reference: "https://expressjs.com/en/resources/middleware/session/#name",
    ..super::COOKIE_SECURE
};
pub(in crate::analyzers::framework_checks) const PATH: Rule = Rule {
    id: "express-session-cookie-path-policy",
    title: "Express session cookie path differs from the selected policy",
    message: "Set the session cookie path to the configured deployment path.",
    reference: "https://expressjs.com/en/resources/middleware/session/#cookiepath",
    ..NAME
};
pub(in crate::analyzers::framework_checks) const MAX_AGE: Rule = Rule {
    id: "express-session-cookie-max-age-policy",
    title: "Express session cookie lacks the required bounded lifetime",
    message: "Set a finite maxAge within the selected deployment policy. Verify server-side session expiry separately.",
    reference: "https://expressjs.com/en/resources/middleware/session/#cookiemaxage",
    ..NAME
};

const MODULES: &[&str] = &["express-session", "cookie-session"];

pub(in crate::analyzers::framework_checks) struct Policy<'a>(
    Vec<(GlobSet, &'a ExpressSessionCookieScope)>,
);

impl<'a> Policy<'a> {
    pub(in crate::analyzers::framework_checks) fn new(
        scopes: &'a [ExpressSessionCookieScope],
        coverage: &mut Vec<AnalysisCoverageIssue>,
    ) -> Self {
        Self(
            scopes
                .iter()
                .filter_map(|scope| match compile_policy_paths(&scope.paths) {
                    Ok(paths) => Some((paths, scope)),
                    Err(error) => {
                        coverage.push(AnalysisCoverageIssue {
                            analyzer: "autoreview-framework-checks".into(),
                            reason: "invalid_policy_glob".into(),
                            scope: "rule".into(),
                            path: Some(".autoreview/config.yaml".into()),
                            line: None,
                            rule: None,
                            detail: format!(
                                "Could not apply artifactChecks.expressSessionCookies: {error}"
                            ),
                        });
                        None
                    }
                })
                .collect(),
        )
    }

    pub(super) fn select(&self, path: &str) -> Selected<'_> {
        let scopes = || self.0.iter().filter(|(paths, _)| paths.is_match(path));
        Selected {
            name: agreed_value(scopes().filter_map(|(_, scope)| scope.expected_name.as_deref())),
            path: agreed_value(scopes().filter_map(|(_, scope)| scope.expected_path.as_deref())),
            max_age: scopes()
                .filter_map(|(_, scope)| scope.max_age_milliseconds)
                .map(std::num::NonZeroU64::get)
                .min(),
        }
    }
}

fn agreed_value<'a>(mut values: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let expected = values.next()?;
    (!expected.is_empty() && values.all(|value| value == expected)).then_some(expected)
}

pub(super) struct Selected<'a> {
    name: Option<&'a str>,
    path: Option<&'a str>,
    max_age: Option<u64>,
}

impl Selected<'_> {
    pub(super) fn is_empty(&self) -> bool {
        self.name.is_none() && self.path.is_none() && self.max_age.is_none()
    }

    pub(super) fn inspect<'t>(
        &self,
        site: &CallSite<'t, '_>,
        calls: &NodeCalls<'t, '_>,
        writes: &BindingWrites<'_>,
    ) -> Vec<AgentFinding> {
        let Some((module, "default")) = calls.stable_api_method(site.call, MODULES, writes) else {
            return Vec::new();
        };
        let Some(options) = argument(site.call, 0)
            .and_then(|argument| unescaped_options(calls, writes, argument, site.source, None))
        else {
            return Vec::new();
        };
        let mut findings = Vec::new();
        let middleware = Middleware {
            module,
            options,
            site,
            calls,
            writes,
        };
        if let Some(expected) = self.name {
            if let Some(anchor) = middleware.name_mismatch(expected) {
                findings.push(policy_finding(&NAME, site, anchor));
            }
        }
        if let Some(cookie) = middleware.cookie_options() {
            if let Some(expected) = self.path {
                if let Some(anchor) = middleware.path_mismatch(cookie, expected) {
                    findings.push(policy_finding(&PATH, site, anchor));
                }
            }
            if let Some(maximum) = self.max_age {
                if let Some(anchor) = middleware.age_mismatch(cookie, maximum) {
                    findings.push(policy_finding(&MAX_AGE, site, anchor));
                }
            }
        }
        findings
    }
}

struct Middleware<'a, 't, 's> {
    module: &'a str,
    options: Node<'t>,
    site: &'a CallSite<'t, 's>,
    calls: &'a NodeCalls<'t, 's>,
    writes: &'a BindingWrites<'a>,
}

impl<'t> Middleware<'_, 't, '_> {
    fn name_mismatch(&self, expected: &str) -> Option<Node<'t>> {
        let mut option = literal_property(self.options, "name", self.site.source)?;
        if option.is_none() && self.module == "express-session" {
            option = literal_property(self.options, "key", self.site.source)?;
        }
        let default = if self.module == "express-session" {
            "connect.sid"
        } else {
            "session"
        };
        self.string_mismatch(option, expected, default)
    }

    fn cookie_options(&self) -> Option<Option<Node<'t>>> {
        if self.module == "cookie-session" {
            return Some(Some(self.options));
        }
        let cookie = literal_property(self.options, "cookie", self.site.source)?;
        match cookie {
            Some(cookie) => Some(Some(unescaped_options(
                self.calls,
                self.writes,
                cookie,
                self.site.source,
                None,
            )?)),
            None => Some(None),
        }
    }

    fn path_mismatch(&self, cookie: Option<Node<'t>>, expected: &str) -> Option<Node<'t>> {
        let option = self.cookie_field(cookie, "path")?;
        self.string_mismatch(option, expected, "/")
    }

    fn age_mismatch(&self, cookie: Option<Node<'t>>, maximum: u64) -> Option<Node<'t>> {
        let max_age = self.cookie_field(cookie, "maxAge")?;
        if self.cookie_field(cookie, "expires")?.is_some() {
            return None;
        }
        let Some(option) = max_age else {
            return Some(self.site.call);
        };
        let origin = resolve_scalar(option, |binding| {
            self.calls.stable_initializer(binding, self.writes)
        })?;
        if origin.kind() == "null" {
            return Some(option);
        }
        let raw = text(origin, self.site.source);
        if origin.kind() != "number" || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let actual = raw
            .parse::<u64>()
            .ok()
            .filter(|value| *value <= 9_007_199_254_740_991)?;
        (actual > maximum).then_some(option)
    }

    fn cookie_field(&self, cookie: Option<Node<'t>>, key: &str) -> Option<Option<Node<'t>>> {
        match cookie {
            Some(cookie) => literal_property(cookie, key, self.site.source),
            None => Some(None),
        }
    }

    fn string_mismatch(
        &self,
        option: Option<Node<'t>>,
        expected: &str,
        default: &str,
    ) -> Option<Node<'t>> {
        match option {
            Some(option) => {
                let origin = self.calls.string_value(option, self.writes)?;
                let actual = string_literal(origin, self.site.source)?;
                (!actual.is_empty() && actual != expected).then_some(option)
            }
            None => (default != expected).then_some(self.site.call),
        }
    }
}

fn policy_finding(rule: &Rule, site: &CallSite<'_, '_>, anchor: Node<'_>) -> AgentFinding {
    let mut primary = location(site.path, anchor, site.source);
    primary.snippet = "Express session cookie setting".into();
    let related = if anchor == site.call {
        Vec::new()
    } else {
        let mut call = location(site.path, site.call, site.source);
        call.snippet = "Express session middleware call".into();
        vec![call]
    };
    let mut finding = rule.finding(primary, related);
    finding.severity = Severity::Info;
    finding
}
