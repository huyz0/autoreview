use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use autoreview_schema::{
    artifact_config::{NpmDependencyGroup as Group, NpmExactDependencyVersionScope},
    AgentFinding, AnalysisCoverageIssue, Location, Side,
};
use semver::Version;
use tree_sitter::Node;

use super::{json_config, Rule};
use crate::analyzers::artifact_policy::{compile_policy_paths, source_lines};

pub(super) const SETTING: &str = "artifactChecks.npmExactDependencyVersions";
pub(super) const RULE: Rule = Rule {
    id: "npm-manifest-exact-dependency-version",
    category: "correctness",
    subcategories: &["web.package-publishing"],
    title: "Selected npm dependency requires an exact registry version",
    message: "Use the approved exact dependency version in this package manifest.",
    reference: "https://docs.npmjs.com/cli/using-npm/package-spec",
};

pub(super) fn run(
    root: &Path,
    paths: &[String],
    scopes: &[NpmExactDependencyVersionScope],
    coverage: &mut Vec<AnalysisCoverageIssue>,
) -> Vec<AgentFinding> {
    let scopes: Vec<_> = scopes
        .iter()
        .filter(|scope| !scope.groups.is_empty())
        .filter_map(|scope| match compile_policy_paths(&scope.paths) {
            Ok(matcher) => Some((matcher, &scope.groups)),
            Err(error) => {
                coverage.push(AnalysisCoverageIssue {
                    analyzer: "autoreview-frameworks".into(),
                    reason: "invalid_policy_glob".into(),
                    scope: "rule".into(),
                    path: Some(".autoreview/config.yaml".into()),
                    line: None,
                    rule: Some(RULE.id.into()),
                    detail: format!("{SETTING} contains an invalid path glob ({error})."),
                });
                None
            }
        })
        .collect();
    let selected: Vec<_> = paths
        .iter()
        .filter(|path| scopes.iter().any(|(matcher, _)| matcher.is_match(path)))
        .cloned()
        .collect();
    json_config::inspect_files(
        root,
        &selected,
        is_manifest,
        json_config::Syntax::Strict,
        |path, source, object, findings| {
            let groups: BTreeSet<_> = scopes
                .iter()
                .filter(|(matcher, _)| matcher.is_match(path))
                .flat_map(|(_, groups)| groups.iter().copied())
                .collect();
            inspect(path, source, object, groups, findings);
        },
    )
}

fn is_manifest(path: &str) -> bool {
    Path::new(path)
        .file_name()
        .is_some_and(|name| name == "package.json")
}

fn inspect(
    path: &str,
    source: &str,
    object: Node<'_>,
    groups: BTreeSet<Group>,
    findings: &mut Vec<AgentFinding>,
) {
    let optional = effective_entries(object, source, "optionalDependencies");
    for group in groups {
        let key = match group {
            Group::Dependencies => "dependencies",
            Group::DevDependencies => "devDependencies",
            Group::OptionalDependencies => "optionalDependencies",
            Group::PeerDependencies => "peerDependencies",
        };
        for (package, (name, value)) in effective_entries(object, source, key) {
            if group == Group::Dependencies && optional.contains_key(&package) {
                continue;
            }
            if !json_config::string(value, source)
                .is_some_and(|version| is_unpinned_registry_spec(&version))
            {
                continue;
            }
            let site = Location {
                path: path.into(),
                range: source_lines(source, &(name.start_byte()..value.end_byte())),
                snippet: package,
                side: Side::New,
            };
            findings.push(RULE.finding(site, Vec::new()));
        }
    }
}

fn effective_entries<'tree>(
    object: Node<'tree>,
    source: &str,
    key: &str,
) -> BTreeMap<String, (Node<'tree>, Node<'tree>)> {
    json_config::member(object, source, key)
        .into_iter()
        .flat_map(|(_, dependencies)| json_config::members(dependencies))
        .filter_map(|pair| Some((json_config::string(pair.0, source)?, pair)))
        .collect()
}

fn is_unpinned_registry_spec(spec: &str) -> bool {
    let spec = spec.trim();
    let version = if let Some(alias) = spec.strip_prefix("npm:") {
        let boundary = alias.rfind('@').filter(|&at| at > 0);
        let (package, version) =
            boundary.map_or((alias, ""), |at| (&alias[..at], &alias[at + 1..]));
        if !valid_alias_target(package) {
            return false;
        }
        version.trim()
    } else {
        spec
    };
    !matches!(version, "." | "..")
        && version.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b' ' | b'\t'
                        | b'.'
                        | b'-'
                        | b'_'
                        | b'+'
                        | b'*'
                        | b'^'
                        | b'~'
                        | b'<'
                        | b'>'
                        | b'='
                        | b'|'
                )
        })
        && Version::parse(version.strip_prefix('v').unwrap_or(version)).is_err()
}

fn valid_alias_target(package: &str) -> bool {
    let valid_name = |name: &str| {
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    };
    if let Some(scoped) = package.strip_prefix('@') {
        scoped
            .split_once('/')
            .is_some_and(|(scope, name)| valid_name(scope) && valid_name(name))
    } else {
        valid_name(package)
    }
}
