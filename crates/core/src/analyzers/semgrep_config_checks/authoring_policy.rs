use std::collections::BTreeSet;

use autoreview_schema::artifact_config::{SemgrepAuthoringCheck as Check, SemgrepAuthoringScope};
use autoreview_schema::{AgentFinding, AnalysisCoverageIssue};
use globset::GlobSet;

use super::super::artifact_policy::{match_policy_paths, Rule};
use super::super::marked_yaml::Node;
use super::{finding, SINGLE_CHILD};

pub(super) const LANGUAGE: Rule = Rule {
    id: "semgrep-config-canonical-language",
    title: "Semgrep rule uses a noncanonical language token",
    enabled_by: "artifactChecks.semgrepAuthoring canonicalLanguages",
    ..SINGLE_CHILD
};

pub(super) const METADATA: Rule = Rule {
    id: "semgrep-config-registry-metadata",
    title: "Semgrep rule does not meet repository registry metadata requirements",
    enabled_by: "artifactChecks.semgrepAuthoring metadata checks",
    ..SINGLE_CHILD
};

pub(super) const MESSAGE: Rule = Rule {
    id: "semgrep-config-message-format",
    title: "Rendered Semgrep message does not fit the repository format",
    enabled_by: "artifactChecks.semgrepAuthoring message format checks",
    ..SINGLE_CHILD
};

pub(super) struct Policy {
    paths: GlobSet,
    checks: Vec<Check>,
}

pub(super) fn compile(
    scopes: &[SemgrepAuthoringScope],
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<Policy> {
    scopes
        .iter()
        .filter_map(|scope| {
            let first_check = scope.checks.first()?;
            let rule = match first_check {
                Check::CanonicalLanguages => &LANGUAGE,
                Check::SingleLineMessage | Check::MessageWhitespace => &MESSAGE,
                _ => &METADATA,
            };
            Some(Policy {
                paths: match_policy_paths(&scope.paths, rule, coverage),
                checks: scope.checks.clone(),
            })
        })
        .collect()
}

pub(super) fn selected(policies: &[Policy], path: &str) -> BTreeSet<Check> {
    policies
        .iter()
        .filter(|policy| policy.paths.is_match(path))
        .flat_map(|policy| policy.checks.iter().copied())
        .collect()
}

pub(super) fn inspect(
    path: &str,
    rule: &Node,
    id: &Node,
    checks: &BTreeSet<Check>,
    findings: &mut Vec<AgentFinding>,
) {
    if checks.contains(&Check::CanonicalLanguages) {
        inspect_languages(path, rule, id, findings);
    }
    if let Some((key, value)) = rule.field("message") {
        inspect_message(path, key, value, id, checks, findings);
    }
    inspect_metadata(path, rule, id, checks, findings);
}

fn inspect_languages(path: &str, rule: &Node, id: &Node, findings: &mut Vec<AgentFinding>) {
    let Some((_, languages)) = rule
        .field("languages")
        .filter(|(_, languages)| !languages.is_tagged())
    else {
        return;
    };
    for language in languages.sequence() {
        let Some(name) = language.string_text() else {
            continue;
        };
        let Some(canonical) = canonical_language(name) else {
            continue;
        };
        findings.push(finding(
            &LANGUAGE,
            path,
            language,
            id,
            &format!("Use {canonical} as the repository language token for {name}."),
        ));
    }
}

fn canonical_language(name: &str) -> Option<&'static str> {
    match name {
        "sh" => Some("bash"),
        "c++" => Some("cpp"),
        "c#" => Some("csharp"),
        "docker" => Some("dockerfile"),
        "ex" => Some("elixir"),
        "golang" => Some("go"),
        "tf" | "terraform" => Some("hcl"),
        "javascript" => Some("js"),
        "kt" => Some("kotlin"),
        "py" => Some("python"),
        "none" => Some("regex"),
        "sol" => Some("solidity"),
        "typescript" => Some("ts"),
        _ => None,
    }
}

fn inspect_message(
    path: &str,
    key: &Node,
    message: &Node,
    id: &Node,
    checks: &BTreeSet<Check>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some(text) = message.string_text() else {
        return;
    };
    if checks.contains(&Check::SingleLineMessage) && text.contains(['\n', '\r']) {
        findings.push(finding(
            &MESSAGE,
            path,
            key,
            id,
            "Write the message as one rendered line. A folded YAML scalar with a stripped final newline can wrap the source.",
        ));
    }
    if checks.contains(&Check::MessageWhitespace) && text.lines().any(repeated_separator) {
        findings.push(finding(
            &MESSAGE,
            path,
            key,
            id,
            "Use one space between visible tokens within the rendered message.",
        ));
    }
}

fn repeated_separator(line: &str) -> bool {
    let mut spaces = 0;
    for character in line.trim().chars() {
        if matches!(character, ' ' | '\t') {
            spaces += 1;
        } else {
            if spaces > 1 {
                return true;
            }
            spaces = 0;
        }
    }
    false
}

pub(super) fn inspect_metadata(
    path: &str,
    rule: &Node,
    id: &Node,
    checks: &BTreeSet<Check>,
    findings: &mut Vec<AgentFinding>,
) {
    let metadata = rule.field("metadata");
    if metadata.is_some_and(|(_, metadata)| !metadata.has_unique_direct_fields()) {
        return;
    }
    let category = metadata
        .and_then(|(_, metadata)| metadata.field("category"))
        .and_then(|(_, value)| value.string_text());
    for &check in checks {
        if let Some((_, metadata)) = metadata {
            match check {
                Check::CweFormat => {
                    inspect_taxonomy(path, metadata, id, "cwe", valid_cwe, findings)
                }
                Check::OwaspFormat => {
                    inspect_taxonomy(path, metadata, id, "owasp", valid_owasp, findings)
                }
                _ => {}
            }
        }
        let issue = match check {
            Check::Category if category.is_none() => {
                if metadata.is_some_and(|(_, metadata)| metadata.field("category").is_some()) {
                    continue;
                }
                Some((
                    metadata.map_or(id, |(key, _)| key),
                    "Declare metadata.category for this repository's registry.".into(),
                ))
            }
            Check::Technology => metadata.and_then(|(key, metadata)| {
                metadata.field("technology").is_none().then_some((
                    key,
                    "Declare metadata.technology when adding metadata to this rule.".into(),
                ))
            }),
            Check::References => metadata
                .and_then(|(_, metadata)| metadata.field("references"))
                .filter(|(_, value)| value.text().is_some() || value.is_mapping())
                .map(|(key, _)| (key, "Use a sequence for metadata.references.".into())),
            Check::RegistryManagedLicense => metadata
                .and_then(|(_, metadata)| metadata.field("license"))
                .map(|(key, _)| {
                    (
                        key,
                        "Leave metadata.license to the repository's publishing registry.".into(),
                    )
                }),
            Check::Confidence | Check::Impact | Check::Likelihood | Check::Subcategory
                if category == Some("security") =>
            {
                metadata.and_then(|(key, metadata)| security_field(check, key, metadata))
            }
            _ => None,
        };
        if let Some((key, message)) = issue {
            findings.push(finding(&METADATA, path, key, id, &message));
        }
    }
}

fn security_field<'a>(
    check: Check,
    metadata_key: &'a Node,
    metadata: &'a Node,
) -> Option<(&'a Node, String)> {
    let field = match check {
        Check::Confidence => "confidence",
        Check::Impact => "impact",
        Check::Likelihood => "likelihood",
        Check::Subcategory => "subcategory",
        _ => return None,
    };
    let Some((key, value)) = metadata.field(field) else {
        return Some((
            metadata_key,
            format!("Declare metadata.{field} for this security rule."),
        ));
    };
    if value.is_tagged() {
        return None;
    }
    if check == Check::Subcategory {
        let valid = value.is_sequence()
            && !value.sequence().is_empty()
            && value.sequence().iter().all(|entry| {
                matches!(
                    entry.string_text(),
                    Some("audit" | "vuln" | "secure default")
                )
            });
        return (!valid).then_some((
            key,
            "Use audit, vuln, or secure default in the metadata.subcategory list.".into(),
        ));
    }
    (!matches!(value.string_text(), Some("LOW" | "MEDIUM" | "HIGH"))).then(|| {
        (
            key,
            format!("Use LOW, MEDIUM, or HIGH for metadata.{field}."),
        )
    })
}

fn inspect_taxonomy(
    path: &str,
    metadata: &Node,
    id: &Node,
    field: &str,
    valid: fn(&str, bool) -> bool,
    findings: &mut Vec<AgentFinding>,
) {
    let Some((key, value)) = metadata.field(field) else {
        return;
    };
    let list = value.is_sequence();
    let values = if list {
        value.sequence()
    } else {
        std::slice::from_ref(value)
    };
    for entry in values {
        let invalid = if entry.is_tagged() {
            false
        } else if let Some(value) = entry.text() {
            entry.string_text().is_none() || !valid(value.trim(), list)
        } else {
            entry.is_mapping() || entry.is_sequence()
        };
        if invalid {
            findings.push(finding(
                &METADATA,
                path,
                if list { entry } else { key },
                id,
                &format!("Use the selected registry's format for metadata.{field} entries."),
            ));
        }
    }
}

fn valid_cwe(value: &str, _list: bool) -> bool {
    value
        .strip_prefix("CWE-")
        .and_then(|value| value.split_once(": "))
        .is_some_and(|(id, title)| {
            !id.is_empty()
                && id.bytes().all(|byte| byte.is_ascii_digit())
                && !title.trim().is_empty()
        })
}

fn valid_owasp(value: &str, list: bool) -> bool {
    let Some((number, detail)) = value.strip_prefix('A').and_then(|tag| tag.split_once(':')) else {
        return false;
    };
    if !(1..=2).contains(&number.len())
        || !number.bytes().all(|byte| byte.is_ascii_digit())
        || !number
            .parse::<u8>()
            .is_ok_and(|number| (1..=10).contains(&number))
    {
        return false;
    }
    if !list {
        return detail.starts_with(char::is_whitespace) && !detail.trim().is_empty();
    }
    if number.len() != 2 {
        return false;
    }
    detail
        .split_once(char::is_whitespace)
        .is_some_and(|(year, title)| {
            year.len() == 4
                && year.bytes().all(|byte| byte.is_ascii_digit())
                && !title
                    .trim_matches(|ch: char| ch.is_whitespace() || ch == '-')
                    .is_empty()
        })
}
