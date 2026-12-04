mod access;
mod boot;
mod settings;

use std::{collections::BTreeSet, path::Path};

use autoreview_schema::{AgentFinding, Location, LocationRange, Side};

use super::{
    artifact_policy::{Rule, read_snapshot_file},
    spring_config::application_format,
};
use access::{Access, AccessPolicy, AccessSettings, StockEndpoint};
use settings::{Document, Setting};

pub(super) const RULE: Rule = Rule {
    id: "spring-actuator-sensitive-web-exposure",
    category: "security",
    subcategory: "network.service-exposure",
    tool: "autoreview-spring-actuator",
    title: "Spring Boot Actuator configuration exposes sensitive endpoints over HTTP",
    reference: "https://docs.spring.io/spring-boot/reference/actuator/endpoints.html",
    enabled_by: "detected Spring Boot application configuration path",
};

const INCLUDE: &str = "management.endpoints.web.exposure.include";
const EXCLUDE: &str = "management.endpoints.web.exposure.exclude";
const PORT: &str = "management.server.port";
const MAX_ACCESS: &str = "management.endpoints.access.max-permitted";
const DEFAULT_ACCESS: &str = "management.endpoints.access.default";
const LEGACY_ENABLED: &str = "management.endpoints.enabled-by-default";
const CONDITIONAL_DOCUMENT_KEYS: &[&str] = &[
    "spring.config.activate.on-profile",
    "spring.config.activate.on-cloud-platform",
    "spring.config.import",
    "spring.profiles",
];
const SENSITIVE: &[&str] = &[
    "auditevents",
    "beans",
    "conditions",
    "configprops",
    "env",
    "heapdump",
    "httpexchanges",
    "httptrace",
    "logfile",
    "loggers",
    "mappings",
    "scheduledtasks",
    "sessions",
    "shutdown",
    "threaddump",
];

pub fn run_spring_actuator(root: &Path, files: &[String]) -> Vec<AgentFinding> {
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    let keys = [
        INCLUDE,
        EXCLUDE,
        PORT,
        MAX_ACCESS,
        DEFAULT_ACCESS,
        LEGACY_ENABLED,
    ]
    .into_iter()
    .chain(CONDITIONAL_DOCUMENT_KEYS.iter().copied())
    .map(str::to_owned)
    .chain(SENSITIVE.iter().flat_map(|endpoint| {
        ["access", "enabled"]
            .into_iter()
            .map(move |field| endpoint_key(endpoint, field))
    }))
    .collect::<Vec<_>>();

    files
        .iter()
        .filter_map(|path| {
            let relative = Path::new(path);
            let format = application_format(relative)?;
            let source = read_snapshot_file(&root, relative)?;
            Some((path, source, format))
        })
        .flat_map(|(path, source, format)| {
            // The Spring property name can be split across nested YAML mappings.
            if !source.contains("management") || !source.contains("exposure") {
                return Vec::new();
            }
            let lines = source.lines().collect::<Vec<_>>();
            let proof = boot::declared(&root, Path::new(path));
            effective_documents(settings::parse(&source, format, &keys))
                .iter()
                .filter_map(|doc| finding(path, &lines, doc, proof.as_ref()))
                .collect()
        })
        .collect()
}

fn effective_documents(documents: Vec<Document>) -> Vec<Document> {
    if documents.len() <= 1
        || documents.iter().any(|document| {
            CONDITIONAL_DOCUMENT_KEYS
                .iter()
                .any(|key| document.contains_key(*key))
        })
    {
        return documents;
    }
    vec![documents.into_iter().flatten().collect()]
}

fn finding(
    path: &str,
    lines: &[&str],
    doc: &Document,
    proof: Option<&boot::Declaration>,
) -> Option<AgentFinding> {
    let include = doc.get(INCLUDE)?;
    let included = include.endpoints()?;
    if included.is_empty() {
        return None;
    }
    let exclude = doc.get(EXCLUDE);
    let excluded = match exclude {
        Some(setting) => setting.endpoints()?,
        None => Vec::new(),
    };
    let has = |items: &[String], name: &str| items.iter().any(|item| item == name);
    if has(&excluded, "*") || scalar(doc, PORT)? == Some("-1") {
        return None;
    }
    let proof = proof.filter(|proof| !proof.modern_only || !has_legacy_settings(doc));
    let availability = Availability::new(doc, proof)?;
    let wildcard = has(&included, "*");
    let mut related: Vec<&Setting> = [EXCLUDE, PORT, MAX_ACCESS, DEFAULT_ACCESS, LEGACY_ENABLED]
        .iter()
        .filter_map(|key| doc.get(*key))
        .collect();
    let message = if wildcard && availability.permits_default() {
        "This document uses a wildcard for Actuator web exposure. Limit the list to required endpoints and verify access controls on the management listener.".to_owned()
    } else {
        let mut endpoints = Vec::new();
        for &endpoint in SENSITIVE {
            if has(&excluded, endpoint) || (!wildcard && !has(&included, endpoint)) {
                continue;
            }
            let access_key = endpoint_key(endpoint, "access");
            let enabled_key = endpoint_key(endpoint, "enabled");
            if availability.permits_endpoint(doc, endpoint, &access_key, &enabled_key) {
                endpoints.push(endpoint);
                related.extend(
                    [&access_key, &enabled_key]
                        .into_iter()
                        .filter_map(|key| doc.get(key)),
                );
            }
        }
        if endpoints.is_empty() {
            return None;
        }
        format!(
            "This document declares Actuator web exposure for {}. Exclude endpoints that operators do not need and verify access controls on the management listener.",
            endpoints.join(", ")
        )
    };

    let primary = location(path, lines, include.start, include.end)?;
    let mut result = RULE.finding(path, primary.range, &primary.snippet, message);
    let mut evidence: BTreeSet<_> = include.linked.iter().map(|&line| (line, line)).collect();
    for setting in related {
        evidence.insert((setting.start, setting.end));
        evidence.extend(setting.linked.iter().map(|&line| (line, line)));
    }
    let mut evidence = evidence
        .into_iter()
        .filter(|&(start, end)| start < include.start || end > include.end)
        .filter_map(|(start, end)| location(path, lines, start, end))
        .collect::<Vec<_>>();
    if let Some(proof) = proof {
        evidence.push(proof.evidence.clone());
    }
    if !evidence.is_empty() {
        result.related_locations = Some(evidence);
    }
    result
        .meta
        .get_or_insert_with(Default::default)
        .insert("cwe".into(), serde_json::json!(["CWE-200"]));
    Some(result)
}

fn has_legacy_settings(doc: &Document) -> bool {
    doc.contains_key(LEGACY_ENABLED)
        || SENSITIVE
            .iter()
            .any(|endpoint| doc.contains_key(&endpoint_key(endpoint, "enabled")))
}

enum Availability {
    Proven(AccessPolicy),
    VersionUnknown {
        maximum: Option<Access>,
        default: Option<Access>,
        legacy_enabled: Option<bool>,
    },
}

impl Availability {
    fn new(doc: &Document, proof: Option<&boot::Declaration>) -> Option<Self> {
        let maximum = scalar(doc, MAX_ACCESS).and_then(access);
        let default = scalar(doc, DEFAULT_ACCESS).and_then(access);
        let legacy_enabled = scalar(doc, LEGACY_ENABLED).and_then(enabled);
        match proof {
            Some(proof) => AccessPolicy::resolve(
                proof.profile,
                AccessSettings {
                    modern: default.into(),
                    legacy: legacy_enabled.into(),
                },
                maximum.into(),
            )
            .ok()
            .map(Self::Proven),
            None if maximum? != Some(Access::None) => Some(Self::VersionUnknown {
                maximum: maximum?,
                default: default?,
                legacy_enabled: legacy_enabled?,
            }),
            None => None,
        }
    }

    fn permits_default(&self) -> bool {
        match *self {
            Self::Proven(policy) => policy.allows_default_exposure(),
            Self::VersionUnknown {
                default,
                legacy_enabled,
                ..
            } => default != Some(Access::None) && legacy_enabled != Some(false),
        }
    }

    fn permits_endpoint(
        &self,
        doc: &Document,
        endpoint: &str,
        access_key: &str,
        enabled_key: &str,
    ) -> bool {
        let explicit = scalar(doc, access_key).and_then(access);
        let enabled = scalar(doc, enabled_key).and_then(enabled);
        match *self {
            Self::Proven(policy) => {
                let endpoint = match endpoint {
                    "shutdown" => StockEndpoint::Shutdown,
                    "heapdump" => StockEndpoint::HeapDump,
                    _ => StockEndpoint::Readable,
                };
                policy
                    .for_endpoint(
                        endpoint,
                        AccessSettings {
                            modern: explicit.into(),
                            legacy: enabled.into(),
                        },
                    )
                    .is_ok_and(|access| endpoint.permits_web_operation(access))
            }
            Self::VersionUnknown {
                maximum,
                default,
                legacy_enabled,
            } => {
                let Some((explicit, enabled)) = explicit.zip(enabled) else {
                    return false;
                };
                let access = explicit.or(default);
                explicit != Some(Access::None)
                    && enabled != Some(false)
                    && access != Some(Access::None)
                    && enabled.or(legacy_enabled) != Some(false)
                    && (endpoint != "shutdown"
                        || maximum != Some(Access::ReadOnly)
                            && access != Some(Access::ReadOnly)
                            && (explicit == Some(Access::Unrestricted) || enabled == Some(true)))
            }
        }
    }
}

fn endpoint_key(endpoint: &str, field: &str) -> String {
    format!("management.endpoint.{endpoint}.{field}")
}

fn scalar<'a>(doc: &'a Document, key: &str) -> Option<Option<&'a str>> {
    match doc.get(key) {
        Some(setting) => setting.scalar().map(Some),
        None => Some(None),
    }
}

fn access(value: Option<&str>) -> Option<Option<Access>> {
    match value {
        None => Some(None),
        Some(value) if value.eq_ignore_ascii_case("none") => Some(Some(Access::None)),
        Some(value) if value.eq_ignore_ascii_case("unrestricted") => {
            Some(Some(Access::Unrestricted))
        }
        Some(value)
            if value
                .replace(['-', '_'], "")
                .eq_ignore_ascii_case("readonly") =>
        {
            Some(Some(Access::ReadOnly))
        }
        Some(_) => None,
    }
}

fn enabled(value: Option<&str>) -> Option<Option<bool>> {
    match value {
        None => Some(None),
        Some(value) if value.eq_ignore_ascii_case("false") => Some(Some(false)),
        Some(value) if value.eq_ignore_ascii_case("true") => Some(Some(true)),
        Some(_) => None,
    }
}

fn location(path: &str, lines: &[&str], start: u32, end: u32) -> Option<Location> {
    let snippet = lines
        .get(start.checked_sub(1)? as usize..end as usize)?
        .join("\n");
    Some(Location {
        path: path.into(),
        range: LocationRange {
            start_line: start,
            end_line: (end > start).then_some(end),
            ..Default::default()
        },
        snippet,
        side: Side::New,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn scan(sources: &[(&str, &str)]) -> Vec<AgentFinding> {
        let root = tempfile::tempdir().unwrap();
        let mut files = Vec::new();
        for &(path, source) in sources {
            let target = root.path().join(path);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::write(target, source).unwrap();
            files.push(path.to_string());
        }
        run_spring_actuator(root.path(), &files)
    }

    #[test]
    fn normalizes_yaml_and_properties_and_cites_exclusion_evidence() {
        let yaml = r#"management:
  endpoints.web:
    exposure:
      include:
        - health
        - env
        - heapdump
        - logfile
      exclude: env, logfile
"#;
        let properties = "management.endpoints.web.exposure.include[0] : health\n\
                          management.endpoints.web.exposure.include[1] : heapdump\n\
                          management.endpoints.web.exposure.include[2] : env\n\
                          management.endpoints.web.exposure.exclude[0] : env\n";
        let wildcard = "management.endpoints.web.exposure.include : \\\n  *\n";
        let findings = scan(&[
            ("a/src/main/resources/application.yml", yaml),
            (
                "b/src/main/resources/config/application-prod.properties",
                properties,
            ),
            ("c/src/main/resources/application.properties", wildcard),
            ("docs/application.yml", yaml),
            ("c/src/test/resources/application.properties", wildcard),
        ]);
        assert_eq!(findings.len(), 3, "{findings:#?}");
        assert_eq!(findings[0].location.range.start_line, 4);
        for (index, evidence_line) in [(0, 9), (1, 4)] {
            let hit = &findings[index];
            assert!(hit.message.contains("for heapdump."));
            assert!(
                hit.related_locations
                    .iter()
                    .flatten()
                    .any(|loc| loc.range.start_line == evidence_line)
            );
        }
        assert_eq!(findings[2].location.range.end_line, Some(2));
        assert!(findings[2].message.contains("wildcard"));
    }

    #[test]
    fn applies_declared_endpoint_access_and_leaves_unknown_settings_quiet() {
        let cases = [
            (
                "yaml-max",
                "management:\n  endpoints:\n    access:\n      maxPermitted: none\n    web.exposure.include: '*'\n",
            ),
            (
                "yaml-none",
                "management.endpoints.web.exposure.include: '*'\nmanagement.endpoints.web.exposure.exclude: '*'\n",
            ),
            (
                "yaml-computed",
                "management.endpoints.web.exposure.include: '${OPS:health}'\n",
            ),
            (
                "yaml-ambiguous",
                "management.endpoints.web.exposure.include: '*'\nmanagement:\n  endpoints.web.exposure.include: health\n",
            ),
            (
                "yaml-local",
                "management.server.port: -1\nmanagement.endpoints.web.exposure.include: '*'\n",
            ),
            (
                "yaml-disabled",
                "management.endpoints.web.exposure.include: 'env,health'\nmanagement.endpoint.env.access: none\n",
            ),
            (
                "yaml-safe",
                "management.endpoints.web.exposure.include: [health, info, prometheus]\n",
            ),
            (
                "yaml-deny-default",
                "management.endpoints.web.exposure.include: '*'\nmanagement.endpoints.access.default: none\nmanagement.endpoint.health.access: read-only\n",
            ),
            (
                "yaml-allow-override",
                "management.endpoints.web.exposure.include: '*'\nmanagement.endpoints.access.default: none\nmanagement.endpoint.env.access: read-only\n",
            ),
            (
                "yaml-read-only-shutdown",
                "management.endpoints.web.exposure.include: shutdown\nmanagement.endpoint.shutdown.access: unrestricted\nmanagement.endpoints.access.max-permitted: read-only\n",
            ),
            (
                "yaml-unknown-other-endpoint",
                "management.endpoints.web.exposure.include: [env, heapdump]\nmanagement.endpoint.env.access: '${ENV_ACCESS}'\n",
            ),
        ];
        let owned: Vec<_> = cases
            .iter()
            .map(|(name, source)| {
                (
                    format!("{name}/src/main/resources/application.yaml"),
                    *source,
                )
            })
            .collect();
        let paths: Vec<_> = owned
            .iter()
            .map(|(path, value)| (path.as_str(), *value))
            .collect();
        let findings = scan(&paths);
        assert_eq!(findings.len(), 2, "{findings:#?}");
        assert!(
            findings[0]
                .location
                .path
                .starts_with("yaml-allow-override/")
        );
        assert!(findings[0].message.contains("for env."));
        assert!(
            findings[1]
                .location
                .path
                .starts_with("yaml-unknown-other-endpoint/")
        );
        assert!(findings[1].message.contains("for heapdump."));
    }
}
