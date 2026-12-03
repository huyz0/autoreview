use std::{
    collections::{BTreeMap, BTreeSet},
    io::ErrorKind,
    path::Path,
};

use autoreview_schema::{AgentFinding, Location, LocationRange, Severity, Side};

use super::{
    artifact_policy::{read_snapshot_file, Rule},
    marked_yaml::{document, Node},
};

pub(super) const RELEASE_AGE: Rule = Rule {
    id: "renovate-explicit-minimum-release-age-disabled",
    category: "security",
    subcategory: "supply-chain.dependency-resolution",
    tool: "autoreview-renovate",
    title: "Renovate configuration explicitly disables a release-age delay",
    reference: "https://docs.renovatebot.com/configuration-options/#minimumreleaseage",
    enabled_by: "Renovate repository configuration",
};

// Renovate selects the first existing repository config. Unsupported formats
// still take their places ahead of later files.
const CONFIG_PATHS: &[&str] = &[
    "renovate.json",
    "renovate.jsonc",
    "renovate.json5",
    ".github/renovate.json",
    ".github/renovate.jsonc",
    ".github/renovate.json5",
    ".gitlab/renovate.json",
    ".gitlab/renovate.jsonc",
    ".gitlab/renovate.json5",
    ".renovaterc",
    ".renovaterc.json",
    ".renovaterc.jsonc",
    ".renovaterc.json5",
];

pub fn run(root: &Path, paths: &[String]) -> Vec<AgentFinding> {
    if !paths.iter().any(|path| {
        CONFIG_PATHS
            .iter()
            .any(|name| Path::new(path) == Path::new(name))
    }) {
        return Vec::new();
    }
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    let Some(config) = selected_config(&root) else {
        return Vec::new();
    };
    if !paths
        .iter()
        .any(|path| Path::new(path) == Path::new(config))
    {
        return Vec::new();
    }
    let Some(source) = read_snapshot_file(&root, Path::new(config)) else {
        return Vec::new();
    };
    inspect(config, &source)
}

fn selected_config(root: &Path) -> Option<&'static str> {
    for &candidate in CONFIG_PATHS {
        match root.join(candidate).symlink_metadata() {
            Ok(metadata) => return metadata.is_file().then_some(candidate),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    None
}

#[derive(Clone, Copy)]
enum Age<'a> {
    Positive(&'a Node),
    Disabled(&'a Node),
    Unknown,
}

fn age<'a>(key: &'a Node, value: &Node) -> Age<'a> {
    if value.is_null() || value.string_text() == Some("0 days") {
        return Age::Disabled(key);
    }
    let positive = value.string_text().is_some_and(|value| {
        let Some((count, unit)) = value.split_once(' ') else {
            return false;
        };
        !count.is_empty()
            && count.bytes().all(|byte| byte.is_ascii_digit())
            && count.parse::<u32>().is_ok_and(|count| count > 0)
            && matches!(
                unit,
                "minute"
                    | "minutes"
                    | "hour"
                    | "hours"
                    | "day"
                    | "days"
                    | "week"
                    | "weeks"
                    | "month"
                    | "months"
                    | "year"
                    | "years"
            )
    });
    if positive {
        Age::Positive(key)
    } else {
        Age::Unknown
    }
}

fn inspect(path: &str, source: &str) -> Vec<AgentFinding> {
    // The marked parser preserves key locations and rejects duplicate fields.
    // Validate the JSON subset independently before reading any policy values.
    if serde_json::from_str::<serde::de::IgnoredAny>(source).is_err() {
        return Vec::new();
    }
    let Some(config) = document(source) else {
        return Vec::new();
    };
    if !config.has_unique_direct_fields()
        || has_field(
            &config,
            &[
                "extends",
                "force",
                "configFileNames",
                "inheritConfig",
                "useBaseBranchConfig",
            ],
        )
        || config
            .field("enabled")
            .is_some_and(|(_, enabled)| enabled.boolean() != Some(true))
    {
        return Vec::new();
    }
    let default = config
        .field("minimumReleaseAge")
        .map(|(key, value)| age(key, value));
    let mut findings = Vec::new();
    if let Some(Age::Disabled(key)) = default {
        findings.push(finding(
            path,
            key,
            "The repository configuration explicitly sets no default release-age delay. Set a positive minimumReleaseAge when updates should wait.",
            Vec::new(),
        ));
    }
    let Some((_, rules)) = config
        .field("packageRules")
        .filter(|(_, rules)| rules.is_sequence())
    else {
        return findings;
    };
    if config
        .fields()
        .iter()
        .any(|(key, value)| key.text() != Some("packageRules") && has_nested_age(value))
    {
        return findings;
    }
    let Some(rules) = package_rules(rules) else {
        return findings;
    };
    let mut fallback = match default {
        Some(Age::Positive(key)) => Some(key),
        _ => None,
    };
    let mut packages = BTreeMap::new();
    for (index, rule) in rules.iter().enumerate() {
        let Some(names) = &rule.names else {
            // An unresolved age rule may affect every previously seen package.
            fallback = None;
            packages.clear();
            continue;
        };
        for name in names {
            let (baseline, winner) = packages.entry(name).or_insert((fallback, None));
            match rule.age {
                Age::Positive(key) => (*baseline, *winner) = (Some(key), None),
                Age::Disabled(key) => {
                    *winner = baseline.map(|baseline| (index, (key, baseline, rule.selector)));
                }
                Age::Unknown => (*baseline, *winner) = (None, None),
            }
        }
    }
    let disables: BTreeMap<_, _> = packages
        .into_values()
        .filter_map(|(_, winner)| winner)
        .collect();
    for (_, (key, baseline, selector)) in disables {
        let mut related = vec![evidence(
            path,
            baseline,
            "Positive local release-age baseline",
        )];
        if let Some(selector) = selector {
            related.push(evidence(path, selector, "Exact package-name selector"));
        }
        findings.push(finding(
            path,
            key,
            "The last applicable local age setting for an exact package opts out of a positive delay. Remove this override to retain the local policy.",
            related,
        ));
    }
    findings
}

struct PackageRule<'a> {
    names: Option<BTreeSet<String>>,
    selector: Option<&'a Node>,
    age: Age<'a>,
}

fn package_rules(rules: &Node) -> Option<Vec<PackageRule<'_>>> {
    let mut parsed = Vec::new();
    for rule in rules.sequence() {
        if !rule.has_unique_direct_fields()
            || has_field(
                rule,
                &[
                    "extends",
                    "force",
                    "enabled",
                    "overridePackageName",
                    "overrideDepName",
                    "overrideDatasource",
                ],
            )
            || has_nested_age(rule)
        {
            return None;
        }
        let Some((key, value)) = rule.field("minimumReleaseAge") else {
            continue;
        };
        let selector = rule.field("matchPackageNames");
        let names = selector
            .filter(|_| {
                rule.fields().iter().all(|(key, _)| {
                    key.text().is_some_and(|name| {
                        name == "matchPackageNames"
                            || !(name.starts_with("match") || name.starts_with("exclude"))
                    })
                })
            })
            .and_then(|(_, names)| exact_names(names));
        let age = if names.is_some() {
            age(key, value)
        } else {
            Age::Unknown
        };
        parsed.push(PackageRule {
            names,
            selector: selector.map(|(key, _)| key),
            age,
        });
    }
    Some(parsed)
}

fn exact_names(names: &Node) -> Option<BTreeSet<String>> {
    if !names.is_sequence() || names.sequence().is_empty() {
        return None;
    }
    names
        .sequence()
        .iter()
        .map(|name| {
            let value = name.string_text()?;
            (!value.is_empty()
                && !value.starts_with('/')
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric()
                        || matches!(byte, b'.' | b'_' | b'-' | b'@' | b'/' | b':')
                }))
            .then(|| value.to_ascii_lowercase())
        })
        .collect()
}

fn has_field(node: &Node, names: &[&str]) -> bool {
    names.iter().any(|name| node.field(name).is_some())
}

fn has_nested_age(node: &Node) -> bool {
    node.fields().iter().any(|(_, value)| contains_age(value))
        || node.sequence().iter().any(contains_age)
}

fn contains_age(node: &Node) -> bool {
    node.field("minimumReleaseAge").is_some() || has_nested_age(node)
}

fn range(key: &Node) -> LocationRange {
    LocationRange {
        start_line: key.line,
        end_line: Some(key.line),
        ..LocationRange::default()
    }
}

fn evidence(path: &str, key: &Node, snippet: &str) -> Location {
    Location {
        path: path.into(),
        range: range(key),
        snippet: snippet.into(),
        side: Side::New,
    }
}

fn finding(path: &str, key: &Node, message: &str, related: Vec<Location>) -> AgentFinding {
    let mut result = RELEASE_AGE.finding(path, range(key), "minimumReleaseAge", message.into());
    result.severity = Severity::Info;
    result.related_locations = (!related.is_empty()).then_some(related);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_the_last_known_package_age_and_proves_a_positive_baseline() {
        let source = r#"{
  "minimumReleaseAge": "3 days",
  "packageRules": [
    {"matchPackageNames": ["@scope/Example"], "minimumReleaseAge": null},
    {"matchPackageNames": ["other"], "minimumReleaseAge": "1 day"},
    {"matchPackageNames": ["@scope/example"], "description": "Keep policy"}
  ]
}"#;
        let hits = inspect("renovate.json", source);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].location.range.start_line, 4);
        assert_eq!(
            hits[0].related_locations.as_ref().unwrap()[0]
                .range
                .start_line,
            2
        );
        let restored = source.replace(
            "\"description\": \"Keep policy\"",
            "\"minimumReleaseAge\": \"1 day\"",
        );
        assert!(inspect("renovate.json", &restored).is_empty());
        let unknown = restored.replace("\"@scope/example\"", "\"@scope/*\"");
        assert!(inspect("renovate.json", &unknown).is_empty());
    }

    #[test]
    fn selects_one_repository_config_in_documented_order() {
        let root = tempfile::tempdir().unwrap();
        let preferred = root.path().join("renovate.jsonc");
        let later = root.path().join(".github/renovate.json");
        std::fs::create_dir_all(later.parent().unwrap()).unwrap();
        std::fs::write(&later, r#"{"minimumReleaseAge": "0 days"}"#).unwrap();
        let changed = vec![".github/renovate.json".into()];
        assert_eq!(run(root.path(), &changed).len(), 1);
        std::fs::write(preferred, "// config\n{}").unwrap();
        assert!(run(root.path(), &changed).is_empty());
    }
}
