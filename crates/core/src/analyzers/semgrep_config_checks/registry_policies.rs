use std::{collections::BTreeSet, sync::LazyLock};

use autoreview_schema::{
    artifact_config::{SemgrepCeVersion, SemgrepRegistryPolicyScope},
    AgentFinding, AnalysisCoverageIssue, Severity,
};
use globset::GlobSet;
use semver::Version;
use serde::Deserialize;

use super::super::{
    artifact_policy::{match_policy_paths, Rule},
    marked_yaml::Node,
};
use super::{finding, SINGLE_CHILD};

pub(super) const UNKNOWN_ENGINE_OPTION: Rule = Rule {
    id: "semgrep-config-engine-option-unknown",
    title: "Semgrep rule declares an option unknown to the selected CE release",
    enabled_by: "artifactChecks.semgrepRegistryPolicies semgrepCeVersion",
    ..SINGLE_CHILD
};

pub(super) const RESTRICTED_CWE: Rule = Rule {
    id: "semgrep-config-cwe-mapping-restricted",
    title: "Semgrep rule uses a CWE restricted by the repository mapping policy",
    enabled_by: "artifactChecks.semgrepRegistryPolicies CWE mapping",
    reference: "https://cwe.mitre.org/documents/cwe_usage/guidance.html",
    ..SINGLE_CHILD
};

pub(super) struct Scope<'a> {
    paths: GlobSet,
    settings: &'a SemgrepRegistryPolicyScope,
}

pub(super) fn compile<'a>(
    scopes: &'a [SemgrepRegistryPolicyScope],
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<Scope<'a>> {
    scopes
        .iter()
        .filter_map(|settings| {
            let rule = if settings.semgrep_ce_version.is_some() {
                &UNKNOWN_ENGINE_OPTION
            } else if !settings.prohibited_cwe_ids.is_empty()
                || !settings.discouraged_cwe_ids.is_empty()
            {
                &RESTRICTED_CWE
            } else {
                return None;
            };
            Some(Scope {
                paths: match_policy_paths(&settings.paths, rule, coverage),
                settings,
            })
        })
        .collect()
}

#[derive(Default)]
pub(super) struct Selected {
    versions: BTreeSet<SemgrepCeVersion>,
    prohibited: BTreeSet<u32>,
    discouraged: BTreeSet<u32>,
}

pub(super) fn selected(scopes: &[Scope<'_>], path: &str) -> Selected {
    let mut selected = Selected::default();
    for scope in scopes.iter().filter(|scope| scope.paths.is_match(path)) {
        selected.versions.extend(scope.settings.semgrep_ce_version);
        selected
            .prohibited
            .extend(&scope.settings.prohibited_cwe_ids);
        selected
            .discouraged
            .extend(&scope.settings.discouraged_cwe_ids);
    }
    selected
}

impl Selected {
    pub(super) fn is_empty(&self) -> bool {
        self.versions.is_empty() && self.prohibited.is_empty() && self.discouraged.is_empty()
    }

    pub(super) fn inspect(
        &self,
        path: &str,
        rule: &Node,
        id: &Node,
        findings: &mut Vec<AgentFinding>,
    ) {
        if let Some(version) = self.versions.first().filter(|_| self.versions.len() == 1) {
            inspect_options(path, rule, id, *version, findings);
        }
        if !self.prohibited.is_empty() || !self.discouraged.is_empty() {
            self.inspect_cwe(path, rule, id, findings);
        }
    }

    fn inspect_cwe(&self, path: &str, rule: &Node, id: &Node, findings: &mut Vec<AgentFinding>) {
        let Some((_, metadata)) = rule
            .field("metadata")
            .filter(|(_, node)| node.has_unique_direct_fields())
        else {
            return;
        };
        let Some((key, values)) = metadata
            .field("cwe")
            .filter(|(key, value)| !key.is_tagged() && !value.is_tagged())
        else {
            return;
        };
        let list = values.is_sequence();
        let values = if list {
            values.sequence()
        } else {
            std::slice::from_ref(values)
        };
        for value in values.iter().filter(|value| !value.is_tagged()) {
            let Some(number) = value.string_text().and_then(cwe_id) else {
                continue;
            };
            let prohibited = self.prohibited.contains(&number);
            if !prohibited && !self.discouraged.contains(&number) {
                continue;
            }
            let message = if prohibited {
                format!("Repository policy prohibits mapping this rule to CWE-{number}. Choose a permitted mapping that describes the issue.")
            } else {
                format!("Repository policy discourages CWE-{number}. Check whether a more specific vulnerability mapping applies.")
            };
            let mut hit = finding(
                &RESTRICTED_CWE,
                path,
                if list { value } else { key },
                id,
                &message,
            );
            if !prohibited {
                hit.severity = Severity::Low;
            }
            findings.push(hit);
        }
    }
}

fn cwe_id(value: &str) -> Option<u32> {
    let value = value.trim().strip_prefix("CWE-")?;
    let number = value.split_once(':').map_or(value, |(number, _)| number);
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    number.parse().ok()
}

#[derive(Deserialize)]
struct OptionManifest {
    option_keys: BTreeSet<String>,
}

static CE_1_100_0: LazyLock<OptionManifest> = LazyLock::new(|| {
    serde_json::from_str(include_str!("options_1_100_0.json"))
        .expect("embedded Semgrep CE 1.100.0 option manifest")
});
static CE_1_150_0: LazyLock<OptionManifest> = LazyLock::new(|| {
    serde_json::from_str(include_str!("options_1_150_0.json"))
        .expect("embedded Semgrep CE 1.150.0 option manifest")
});

fn inspect_options(
    path: &str,
    rule: &Node,
    id: &Node,
    selected: SemgrepCeVersion,
    findings: &mut Vec<AgentFinding>,
) {
    let (version, options) = match selected {
        SemgrepCeVersion::V1_100_0 => (Version::new(1, 100, 0), &CE_1_100_0.option_keys),
        SemgrepCeVersion::V1_150_0 => (Version::new(1, 150, 0), &CE_1_150_0.option_keys),
    };
    let in_range = |key, accepts: fn(&Version, &Version) -> bool| {
        rule.field(key).is_none_or(|(_, bound)| {
            !bound.is_tagged()
                && bound
                    .string_text()
                    .and_then(|bound| Version::parse(bound).ok())
                    .is_some_and(|bound| accepts(&version, &bound))
        })
    };
    if !in_range("min-version", |version, bound| version >= bound)
        || !in_range("max-version", |version, bound| version <= bound)
    {
        return;
    }
    let Some((_, configured)) = rule
        .field("options")
        .filter(|(_, options)| options.has_unique_direct_fields())
    else {
        return;
    };
    for (key, _) in configured
        .fields()
        .iter()
        .filter(|(key, _)| !key.is_tagged())
    {
        let Some(name) = key.string_text() else {
            continue;
        };
        if !options.contains(name) {
            findings.push(finding(
                &UNKNOWN_ENGINE_OPTION, path, key, id,
                &format!("Semgrep CE {version} does not recognize this direct option key. Use a spelling supported by the selected release."),
            ));
        }
    }
}
