use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};
use std::rc::Rc;

use anyhow::Result;
use autoreview_schema::{AgentFinding, Side, SpringReviewConfig};
use sha2::{Digest, Sha256};

use super::source::{self, Document, Origin, Property};
use super::{add_related, finding, SnapshotFiles};

const INCLUDE: &str = "management.endpoints.web.exposure.include";
const EXCLUDE: &str = "management.endpoints.web.exposure.exclude";
const ACTIVATE: &str = "spring.config.activate.on-profile";
const IMPORT: &str = "spring.config.import";
const MAX_FILES: usize = 256;

pub(super) fn is_application_config(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    let Some((name, extension)) = file.rsplit_once('.') else {
        return false;
    };
    matches!(extension, "yaml" | "yml" | "properties")
        && (name == "application" || name.starts_with("application-"))
}

pub(super) fn has_application_config(checkout: &Path, resources: &str) -> bool {
    [
        checkout.join(resources),
        checkout.join(resources).join("config"),
    ]
    .iter()
    .filter_map(|directory| std::fs::read_dir(directory).ok())
    .any(|directory| {
        directory
            .filter_map(Result::ok)
            .take(MAX_FILES)
            .any(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(is_application_config)
            })
    })
}

pub(super) fn resource_root(path: &str) -> Option<(&str, String)> {
    if ![".properties", ".yml", ".yaml"]
        .iter()
        .any(|suffix| path.ends_with(suffix))
    {
        return None;
    }
    if path.starts_with("src/main/resources/") {
        return Some((".", "src/main/resources".to_owned()));
    }
    let (module, _) = path.split_once("/src/main/resources/")?;
    Some((module, format!("{module}/src/main/resources")))
}

#[derive(Default)]
struct Effective {
    properties: BTreeMap<String, Property>,
    duplicates: BTreeMap<String, Vec<Origin>>,
    visited: BTreeSet<String>,
    controls: BTreeMap<(String, usize, String), ExposureControl>,
    exposure_writes: usize,
    incomplete: BTreeSet<String>,
}

struct ExposureControl {
    origin: Origin,
    action: ControlAction,
    affects_exposure: bool,
}

#[derive(PartialEq, Eq)]
enum ControlAction {
    Profile(String),
    ImportPriority(usize),
}

struct ConfigSnapshot<'a> {
    files: &'a mut SnapshotFiles,
    commit: &'a str,
    root: &'a str,
    parsed: BTreeMap<String, Parsed>,
    content_cache: &'a mut BTreeMap<(String, [u8; 32]), Parsed>,
}

#[derive(Clone)]
enum Parsed {
    Missing,
    Documents(Rc<Vec<Document>>),
    Unsupported,
}

impl Parsed {
    fn result(&self) -> Result<Option<Rc<Vec<Document>>>> {
        match self {
            Self::Missing => Ok(None),
            Self::Documents(documents) => Ok(Some(documents.clone())),
            Self::Unsupported => anyhow::bail!("unsupported configuration document"),
        }
    }
}

impl<'a> ConfigSnapshot<'a> {
    fn new(
        files: &'a mut SnapshotFiles,
        commit: &'a str,
        root: &'a str,
        content_cache: &'a mut BTreeMap<(String, [u8; 32]), Parsed>,
    ) -> Self {
        Self {
            files,
            commit,
            root,
            parsed: BTreeMap::new(),
            content_cache,
        }
    }

    fn resolve(&mut self, profiles: &[String]) -> Effective {
        let mut output = Effective::default();
        for profile in std::iter::once(None).chain(profiles.iter().map(Some)) {
            let suffix = profile.map_or_else(String::new, |p| format!("-{p}"));
            if profile.is_some_and(|p| p.is_empty() || p.contains(['/', '\\', '\r', '\n'])) {
                output
                    .incomplete
                    .insert("unsupported profile name".to_owned());
                continue;
            }
            for directory in [self.root.to_owned(), format!("{}/config", self.root)] {
                for extension in ["yaml", "yml", "properties"] {
                    let path = format!("{directory}/application{suffix}.{extension}");
                    self.apply(&path, profiles, &mut output);
                }
            }
        }
        output
    }

    fn documents(&mut self, path: &str) -> Result<Option<Rc<Vec<Document>>>> {
        if let Some(documents) = self.parsed.get(path) {
            return documents.result();
        }
        anyhow::ensure!(
            self.parsed.len() < MAX_FILES,
            "configuration input limit reached"
        );
        let parsed = match self.files.read(self.commit, path)? {
            None => Parsed::Missing,
            Some(contents) => {
                let digest = Sha256::digest(contents.as_bytes()).into();
                self.content_cache
                    .entry((path.to_owned(), digest))
                    .or_insert_with(|| match source::parse(path, &contents) {
                        Ok(documents) => Parsed::Documents(Rc::new(documents)),
                        Err(_) => Parsed::Unsupported,
                    })
                    .clone()
            }
        };
        self.parsed.insert(path.to_owned(), parsed.clone());
        parsed.result()
    }

    fn apply(&mut self, path: &str, profiles: &[String], output: &mut Effective) {
        if !output.visited.insert(path.to_owned()) {
            return;
        }
        let documents = match self.documents(path) {
            Ok(Some(documents)) => documents,
            Ok(None) => return,
            Err(_) => {
                output.incomplete.insert(format!(
                    "could not load supported configuration from {path}"
                ));
                return;
            }
        };
        for (index, doc) in documents.iter().enumerate() {
            let before_document = output.exposure_writes;
            let activation_key = (path.to_owned(), index, ACTIVATE.to_owned());
            let active = doc
                .properties
                .get(ACTIVATE)
                .map_or(Some(true), |activation| {
                    output.controls.insert(
                        activation_key.clone(),
                        ExposureControl {
                            origin: activation.origin.clone(),
                            action: ControlAction::Profile(activation.value.clone()),
                            affects_exposure: false,
                        },
                    );
                    profile_active(&activation.value, profiles)
                });
            match active {
                Some(true) => {}
                Some(false) => continue,
                None => {
                    output
                        .incomplete
                        .insert(format!("unsupported profile expression in {path}"));
                    continue;
                }
            }
            for (key, origin) in &doc.duplicates {
                output
                    .duplicates
                    .entry(key.clone())
                    .or_default()
                    .push(origin.clone());
            }
            if [
                "spring.config.location",
                "spring.config.additional-location",
                "spring.config.name",
                "spring.profiles",
            ]
            .iter()
            .any(|key| doc.properties.contains_key(*key))
                || doc.properties.keys().any(|key| {
                    key == "spring.config.activate.on-cloud-platform"
                        || key.starts_with("spring.profiles.group.")
                        || key.starts_with("spring.profiles.include")
                })
            {
                output
                    .incomplete
                    .insert(format!("custom configuration loading in {path}"));
            }
            for key in [INCLUDE, EXCLUDE] {
                if list_entries(&doc.properties, key).is_some() {
                    output.exposure_writes += 1;
                    output.properties.retain(|existing, _| {
                        existing != key
                            && !existing
                                .strip_prefix(key)
                                .is_some_and(|suffix| suffix.starts_with('['))
                    });
                }
            }
            output.properties.extend(doc.properties.clone());
            let mut exposure_import_order = 0;
            for (import, origin) in list_entries(&doc.properties, IMPORT).into_iter().flatten() {
                let before_import = output.exposure_writes;
                let raw_import = import;
                let optional = import.starts_with("optional:");
                let import = import.strip_prefix("optional:").unwrap_or(import);
                let Some(location) = resolve_import(self.root, path, import) else {
                    output
                        .incomplete
                        .insert(format!("unsupported configuration import in {path}"));
                    continue;
                };
                let missing = matches!(self.documents(&location), Ok(None));
                self.apply(&location, profiles, output);
                if let Some((stem, extension)) = location.rsplit_once('.') {
                    for profile in profiles
                        .iter()
                        .filter(|p| !p.contains(['/', '\\', '\r', '\n']))
                    {
                        self.apply(&format!("{stem}-{profile}.{extension}"), profiles, output);
                    }
                }
                if missing && !optional {
                    output
                        .incomplete
                        .insert(format!("missing required configuration import in {path}"));
                }
                if output.exposure_writes != before_import {
                    output.controls.insert(
                        (path.to_owned(), index, format!("{IMPORT}:{raw_import}")),
                        ExposureControl {
                            origin: origin.clone(),
                            action: ControlAction::ImportPriority(exposure_import_order),
                            affects_exposure: true,
                        },
                    );
                    exposure_import_order += 1;
                }
            }
            if let Some(control) = output.controls.get_mut(&activation_key) {
                control.affects_exposure = output.exposure_writes != before_document;
            }
        }
    }
}

fn profile_active(raw: &str, profiles: &[String]) -> Option<bool> {
    fn atom(part: &str, profiles: &[String]) -> Option<bool> {
        let part = part.trim();
        let name = part.strip_prefix('!').unwrap_or(part);
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        {
            return None;
        }
        let present = profiles.iter().any(|p| p == name);
        Some(if part.starts_with('!') {
            !present
        } else {
            present
        })
    }
    let conjunction = raw.contains('&');
    if conjunction && raw.contains(['|', ',']) {
        return None;
    }
    let mut value = conjunction;
    for part in raw.split(['&', '|', ',']) {
        let matches = atom(part, profiles)?;
        if conjunction {
            value &= matches;
        } else {
            value |= matches;
        }
    }
    Some(value)
}

fn resolve_import(root: &str, referring: &str, value: &str) -> Option<String> {
    let (directory, local) = match value.strip_prefix("classpath:") {
        Some(local) => (root, local.trim_start_matches('/')),
        None => (referring.rsplit_once('/')?.0, value),
    };
    if local.is_empty()
        || local.contains([':', '$', '\\', '\n', '\r', '*'])
        || !Path::new(local)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        || ![".properties", ".yml", ".yaml"]
            .iter()
            .any(|suffix| local.ends_with(suffix))
    {
        return None;
    }
    Some(format!("{directory}/{local}"))
}

fn list<'a>(properties: &'a BTreeMap<String, Property>, key: &str) -> Option<Vec<&'a str>> {
    Some(
        list_entries(properties, key)?
            .into_iter()
            .map(|(value, _)| value)
            .collect(),
    )
}

fn list_entries<'a>(
    properties: &'a BTreeMap<String, Property>,
    key: &str,
) -> Option<Vec<(&'a str, &'a Origin)>> {
    if let Some(property) = properties.get(key) {
        return Some(
            property
                .value
                .split(',')
                .map(str::trim)
                .filter(|word| !word.is_empty())
                .map(|word| (word, &property.origin))
                .collect(),
        );
    }
    let mut result = Vec::new();
    for index in 0.. {
        let name = format!("{key}[{index}]");
        let Some(property) = properties.get(&name) else {
            break;
        };
        result.push((property.value.trim(), &property.origin));
    }
    (!result.is_empty()).then_some(result)
}

fn list_origin<'a>(properties: &'a BTreeMap<String, Property>, key: &str) -> Option<&'a Origin> {
    properties
        .get(key)
        .or_else(|| properties.get(&format!("{key}[0]")))
        .map(|value| &value.origin)
}

pub(super) fn analyze(
    files: &mut SnapshotFiles,
    base: &str,
    head: &str,
    roots: &BTreeMap<String, String>,
    changed: &BTreeSet<&str>,
    config: &SpringReviewConfig,
) -> (Vec<AgentFinding>, BTreeSet<String>) {
    let defaults = vec![vec!["default".to_owned()]];
    let profile_sets = if config.profiles.is_empty() {
        &defaults
    } else {
        &config.profiles
    };
    let mut findings = Vec::new();
    let mut warnings = BTreeSet::new();
    if profile_sets.len() > 16 || profile_sets.iter().any(|set| set.len() > 16) {
        warnings.insert(
            "configuration profile limit exceeded (16 sets and 16 profiles per set)".to_owned(),
        );
        return (findings, warnings);
    }
    for (module, root) in roots {
        let mut both = Vec::new();
        let mut content_cache = BTreeMap::new();
        for revision in [base, head] {
            let mut snapshot = ConfigSnapshot::new(files, revision, root, &mut content_cache);
            both.push(
                profile_sets
                    .iter()
                    .map(|profile| snapshot.resolve(profile))
                    .collect::<Vec<_>>(),
            );
        }
        for ((before, after), profiles) in both[0].iter().zip(&both[1]).zip(profile_sets) {
            let scope = if profiles.is_empty() {
                "(none)".to_owned()
            } else {
                profiles.join(",")
            };
            if !before
                .visited
                .iter()
                .chain(&after.visited)
                .any(|path| changed.contains(path.as_str()))
            {
                continue;
            }
            let case = Case {
                before,
                after,
                changed,
                module,
                scope: &scope,
                config,
            };
            findings.extend(case.duplicate_findings());
            if before.incomplete.is_empty() && after.incomplete.is_empty() {
                findings.extend(case.policy_findings());
            } else {
                warnings.extend(
                    before
                        .incomplete
                        .iter()
                        .chain(&after.incomplete)
                        .map(|reason| format!("module {module}, profile {scope}: {reason}")),
                );
            }
        }
    }
    (findings, warnings)
}

struct Case<'a> {
    before: &'a Effective,
    after: &'a Effective,
    changed: &'a BTreeSet<&'a str>,
    module: &'a str,
    scope: &'a str,
    config: &'a SpringReviewConfig,
}

impl Case<'_> {
    fn duplicate_findings(&self) -> Vec<AgentFinding> {
        let mut findings = Vec::new();
        for (key, origins) in &self.after.duplicates {
            let previous = self.before.duplicates.get(key);
            let mut seen = BTreeMap::new();
            for origin in origins {
                let count = seen.entry(&origin.path).or_insert(0);
                *count += 1;
                if self.changed.contains(origin.path.as_str())
                    && previous.map_or(0, |items| {
                        items.iter().filter(|item| item.path == origin.path).count()
                    }) < *count
                {
                    findings.push(finding(
                        "spring-config-duplicate-property",
                        "correctness",
                        "Duplicate property in one configuration document.",
                        (origin, Side::New),
                        None,
                        (self.module, self.scope),
                    ));
                }
            }
        }
        findings
    }

    fn policy_findings(&self) -> Vec<AgentFinding> {
        let mut findings = Vec::new();
        findings.extend(self.actuator_exposure());
        for (key, limit) in &self.config.client_deadlines {
            let Some(item) = self.after.properties.get(key) else {
                continue;
            };
            let after = resolve(&item.value, self.after, self.config, 0);
            let before = self
                .before
                .properties
                .get(key)
                .map(|value| resolve(&value.value, self.before, self.config, 0));
            if let Ok(value) = after {
                let out_of_range = |value| {
                    duration_ms(value).is_some_and(|ms| ms < limit.min_ms || ms > limit.max_ms)
                };
                if out_of_range(&value)
                    && !before
                        .as_ref()
                        .is_some_and(|previous| previous.as_deref().is_ok_and(out_of_range))
                {
                    if let Some(cause) = self
                        .cause(key)
                        .or_else(|| self.placeholder_cause(&item.value))
                    {
                        findings.push(finding("spring-client-deadline-policy", "correctness",
                            &format!("A configured client deadline is outside the permitted range of {} to {} ms.", limit.min_ms, limit.max_ms),
                            (&item.origin, Side::New), Some(cause), (self.module, self.scope)));
                    }
                }
            }
        }
        if self.config.closed_config_inputs {
            for (key, item) in &self.after.properties {
                if resolve(&item.value, self.after, self.config, 0) != Err(Resolution::Missing) {
                    continue;
                }
                if self.before.properties.get(key).is_some_and(|previous| {
                    resolve(&previous.value, self.before, self.config, 0)
                        == Err(Resolution::Missing)
                }) {
                    continue;
                }
                if let Some(cause) = self
                    .cause(key)
                    .or_else(|| self.placeholder_cause(&item.value))
                {
                    findings.push(finding(
                        "spring-config-unresolved-required-placeholder",
                        "correctness",
                        "A required placeholder is missing from the declared configuration inputs.",
                        (&item.origin, Side::New),
                        Some(cause),
                        (self.module, self.scope),
                    ));
                }
            }
        }
        findings
    }

    fn actuator_exposure(&self) -> Option<AgentFinding> {
        let allowed = self.config.allowed_actuator_endpoints.as_ref()?;
        let before = self.disallowed(self.before, allowed)?;
        let after = self.disallowed(self.after, allowed)?;
        let include = list_entries(&self.after.properties, INCLUDE)?;
        let dropped_exclusion = after.contains("*") && before.contains("*") && {
            let before = list(&self.before.properties, EXCLUDE).unwrap_or_default();
            let after = list(&self.after.properties, EXCLUDE).unwrap_or_default();
            before.iter().any(|endpoint| {
                !after.contains(endpoint) && !allowed.iter().any(|allowed| allowed == endpoint)
            })
        };
        let primary = include.into_iter().find_map(|(endpoint, origin)| {
            ((after.contains(endpoint) && !before.contains(endpoint))
                || (endpoint == "*" && dropped_exclusion))
                .then_some(origin)
        })?;

        let mut causes = self.changed_list_entries(INCLUDE);
        causes.extend(self.changed_list_entries(EXCLUDE));
        causes.extend(self.control_causes());
        if causes.is_empty() {
            return None;
        }

        let mut item = finding(
            "spring-actuator-exposure-policy",
            "security",
            "This change broadens the configured Actuator web exposure beyond the endpoint allowlist.",
            (primary, Side::New),
            None,
            (self.module, self.scope),
        );
        for (origin, side) in causes {
            add_related(&mut item, origin, side);
        }
        Some(item)
    }

    fn changed_list_entries(&self, key: &str) -> Vec<(&Origin, Side)> {
        let before = list_entries(&self.before.properties, key).unwrap_or_default();
        let after = list_entries(&self.after.properties, key).unwrap_or_default();
        let mut changes = Vec::new();
        for (entries, other, state, other_state, side) in [
            (&after, &before, self.after, self.before, Side::New),
            (&before, &after, self.before, self.after, Side::Old),
        ] {
            changes.extend(entries.iter().filter_map(|(value, origin)| {
                (!other.iter().any(|(value_other, _)| value == value_other)
                    && self.changed.contains(origin.path.as_str()))
                .then_some((*origin, side))
            }));
            // A replacement list can remove an inherited entry while only
            // spelling out values that were already present.
            let removes_entry = other
                .iter()
                .any(|(value, _)| !entries.iter().any(|(current, _)| current == value));
            if removes_entry {
                if let Some(origin) = list_origin(&state.properties, key).filter(|origin| {
                    self.changed.contains(origin.path.as_str())
                        && (entries.is_empty()
                            || Some(*origin) != list_origin(&other_state.properties, key))
                }) {
                    changes.push((origin, side));
                }
            }
        }
        changes
    }

    fn control_causes(&self) -> impl Iterator<Item = (&Origin, Side)> {
        [
            (&self.after.controls, &self.before.controls, Side::New),
            (&self.before.controls, &self.after.controls, Side::Old),
        ]
        .into_iter()
        .flat_map(move |(current, other, side)| {
            current.iter().filter_map(move |(id, control)| {
                let previous = other.get(id);
                (self.changed.contains(control.origin.path.as_str())
                    && (control.affects_exposure
                        || previous.is_some_and(|other| other.affects_exposure))
                    && previous.is_none_or(|other| other.action != control.action))
                .then_some((&control.origin, side))
            })
        })
    }

    fn disallowed<'a>(
        &self,
        state: &'a Effective,
        allowed: &[String],
    ) -> Option<BTreeSet<&'a str>> {
        let include = list(&state.properties, INCLUDE).unwrap_or_default();
        let exclude = list(&state.properties, EXCLUDE).unwrap_or_default();
        if include
            .iter()
            .chain(&exclude)
            .any(|value| value.contains("${"))
        {
            return None;
        }
        if exclude.contains(&"*") || allowed.iter().any(|endpoint| endpoint == "*") {
            return Some(BTreeSet::new());
        }
        Some(
            include
                .into_iter()
                .filter(|value| {
                    !exclude.contains(value) && !allowed.iter().any(|endpoint| endpoint == value)
                })
                .collect(),
        )
    }

    fn cause(&self, key: &str) -> Option<(&Origin, Side)> {
        let before = self.before.properties.get(key);
        let after = self.after.properties.get(key);
        if before.map(|item| &item.value) == after.map(|item| &item.value)
            && list(&self.before.properties, key) == list(&self.after.properties, key)
        {
            return None;
        }
        [
            (list_origin(&self.after.properties, key), Side::New),
            (list_origin(&self.before.properties, key), Side::Old),
        ]
        .into_iter()
        .find_map(|(item, side)| {
            item.filter(|origin| self.changed.contains(origin.path.as_str()))
                .map(|origin| (origin, side))
        })
    }

    fn placeholder_cause(&self, value: &str) -> Option<(&Origin, Side)> {
        value
            .split("${")
            .skip(1)
            .filter_map(|rest| rest.split(['}', ':']).next())
            .find_map(|key| self.cause(key))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Resolution {
    Missing,
    Unknown,
}

fn resolve(
    value: &str,
    state: &Effective,
    config: &SpringReviewConfig,
    depth: usize,
) -> Result<String, Resolution> {
    if depth > 16 || value.contains("\\${") {
        return Err(Resolution::Unknown);
    }
    let Some(start) = value.find("${") else {
        return Ok(value.to_owned());
    };
    let (key, default, after) = placeholder(&value[start + 2..]).ok_or(Resolution::Unknown)?;
    let key = resolve(key, state, config, depth + 1)?;
    let item = config
        .config_inputs
        .get(&key)
        .map(String::as_str)
        .or_else(|| state.properties.get(&key).map(|p| p.value.as_str()));
    let replacement = match item {
        Some(item) => resolve(item, state, config, depth + 1)?,
        None => {
            let fallback = default.ok_or(if config.closed_config_inputs {
                Resolution::Missing
            } else {
                Resolution::Unknown
            })?;
            resolve(fallback, state, config, depth + 1)?
        }
    };
    let rest = resolve(after, state, config, depth + 1)?;
    Ok(format!("{}{replacement}{rest}", &value[..start]))
}

fn placeholder(body: &str) -> Option<(&str, Option<&str>, &str)> {
    let mut nested = 0;
    let mut separator = None;
    for (index, token) in body.bytes().enumerate() {
        match token {
            b'{' => nested += 1,
            b':' if nested == 0 && separator.is_none() => separator = Some(index),
            b'}' if nested == 0 => {
                let (key, fallback) = separator.map_or((&body[..index], None), |separator| {
                    (&body[..separator], Some(&body[separator + 1..index]))
                });
                return Some((key, fallback, &body[index + 1..]));
            }
            b'}' => nested -= 1,
            _ => {}
        }
    }
    None
}

fn duration_ms(text: &str) -> Option<u64> {
    let text = text.trim();
    let index = text
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(text.len());
    let amount: u64 = text[..index].parse().ok()?;
    let multiplier = match &text[index..] {
        "" | "ms" => 1,
        "s" => 1000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return None,
    };
    amount.checked_mul(multiplier)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_only_the_used_placeholder_branch() {
        let config = SpringReviewConfig {
            closed_config_inputs: true,
            config_inputs: BTreeMap::from([("KNOWN".to_owned(), "20".to_owned())]),
            ..Default::default()
        };
        let state = Effective::default();
        assert_eq!(
            resolve("${KNOWN:${MISSING}}ms", &state, &config, 0),
            Ok("20ms".to_owned())
        );
        assert_eq!(
            resolve("${MISSING:${KNOWN}}ms", &state, &config, 0),
            Ok("20ms".to_owned())
        );
        assert_eq!(
            resolve("${MISSING}", &state, &config, 0),
            Err(Resolution::Missing)
        );
    }
}
