mod graph;
mod source;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use autoreview_schema::{AgentFinding, Location, LocationRange, Side};
use serde_json::Value;

use super::resolve::source_language;
use crate::analyzers::artifact_policy::{read_snapshot_file, Rule};
use graph::{Graph, Paths};
use source::application_sources;

pub const RULE_ID: &str = "react-next-client-imports-server-only";
pub const TOOL: &str = "autoreview-react-projects";
const FILE_BUDGET: usize = 4096;

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: RULE_ID,
    category: "correctness",
    subcategory: "frontend.client-server-boundaries",
    tool: TOOL,
    title: "Next.js client module imports server-only code",
    reference: "https://nextjs.org/docs/app/getting-started/server-and-client-components",
    enabled_by: "artifactChecks.reactNextApplications",
};

pub fn relevant_change(path: &str) -> bool {
    let path = Path::new(path);
    source_language(path).is_some()
        || matches!(
            path.file_name().and_then(|name| name.to_str()),
            Some("package.json" | "tsconfig.json" | "pnpm-workspace.yaml")
        )
}

pub fn compare(
    base: &Path,
    head: &Path,
    applications: &[String],
    changed_paths: &[String],
) -> Result<Vec<AgentFinding>> {
    let base = base.canonicalize()?;
    let head = head.canonicalize()?;
    let mut findings = BTreeMap::new();
    for app in applications.iter().collect::<BTreeSet<_>>() {
        let directory = app_path(app)?;
        let current = scan(&head, directory).with_context(|| format!("head application {app}"))?;
        if current.is_empty() {
            continue;
        }
        let previous = scan(&base, directory).with_context(|| format!("base application {app}"))?;
        for (identity, mut finding) in current {
            if !previous.contains_key(&identity) {
                add_config_evidence(&mut finding, changed_paths, &base, &head);
                findings.insert(identity, finding);
            }
        }
    }
    Ok(findings.into_values().collect())
}

fn app_path(configured: &str) -> Result<&Path> {
    let path = Path::new(configured);
    anyhow::ensure!(
        configured == "."
            || (!configured.is_empty()
                && !configured.contains(['\\', ':'])
                && path
                    .components()
                    .all(|part| matches!(part, Component::Normal(_)))),
        "React application must be a repository-relative directory or '.'"
    );
    Ok(if configured == "." {
        Path::new("")
    } else {
        path
    })
}

type Identity = (String, String);
type Findings = BTreeMap<Identity, AgentFinding>;

fn scan(root: &Path, app: &Path) -> Result<Findings> {
    let location = root.join(app);
    if location.canonicalize().ok().as_ref() != Some(&location) {
        return Ok(Findings::new());
    }
    let manifest = app.join("package.json");
    let Some(source) = read_snapshot_file(root, &manifest) else {
        return Ok(Findings::new());
    };
    let package: Value =
        serde_json::from_str(&source).with_context(|| format!("invalid {}", manifest.display()))?;
    let uses_next = ["dependencies", "devDependencies", "optionalDependencies"]
        .iter()
        .filter_map(|section| package[*section]["next"].as_str())
        .any(|spec| !spec.is_empty() && !spec.starts_with("npm:"));
    if !uses_next {
        return Ok(Findings::new());
    }

    let mut graph = Graph::new(root);
    let entries = graph.client_entries(application_sources(root, app)?)?;
    let mut findings = Findings::new();
    for (entry, directive) in entries.directives {
        let reachable = graph.reachable(&entry)?;
        for (target, marker) in reachable.markers {
            let mut evidence = import_chain(&entry, &entries.paths);
            evidence.extend(import_chain(&target, &reachable.paths));
            evidence.push(at(&target, marker, "import 'server-only'"));

            let mut finding = RULE.finding(
                &entry,
                LocationRange { start_line: directive, ..LocationRange::default() },
                "use client",
                format!("This client boundary reaches {target}, which imports the Next.js server-only marker. Keep the server-only dependency behind a server boundary."),
            );
            finding.related_locations = Some(evidence);
            findings.insert((entry.clone(), target), finding);
        }
    }
    Ok(findings)
}

fn import_chain<'a>(mut target: &'a str, paths: &'a Paths) -> Vec<Location> {
    let mut evidence = Vec::new();
    while let Some((from, import)) = paths.get(target) {
        evidence.push(at(from, *import, "Resolved runtime import or re-export"));
        target = from;
    }
    evidence.reverse();
    evidence
}

fn at(path: &str, (start, end): (u32, u32), label: &str) -> Location {
    Location {
        path: path.into(),
        range: LocationRange {
            start_line: start,
            end_line: Some(end),
            start_col: None,
            end_col: None,
        },
        snippet: label.into(),
        side: Side::New,
    }
}

fn add_config_evidence(finding: &mut AgentFinding, changed: &[String], base: &Path, head: &Path) {
    // A manifest or tsconfig alongside a module or in an ancestor can alter
    // runtime resolution. Mark these as candidates, since the shared resolver
    // does not expose field-level provenance.
    let related = finding.related_locations.get_or_insert_with(Vec::new);
    let mut directories = BTreeSet::<PathBuf>::new();
    for path in std::iter::once(&finding.location.path).chain(related.iter().map(|l| &l.path)) {
        if let Some(directory) = Path::new(path).parent() {
            directories.extend(directory.ancestors().map(Path::to_owned));
        }
    }
    for path in changed.iter().collect::<BTreeSet<_>>() {
        let file = Path::new(path);
        if !matches!(
            file.file_name().and_then(|n| n.to_str()),
            Some("tsconfig.json" | "package.json" | "pnpm-workspace.yaml")
        ) || file
            .parent()
            .is_none_or(|directory| !directories.contains(directory))
        {
            continue;
        }
        let location = read_snapshot_file(head, file)
            .map(|source| (source, Side::New))
            .or_else(|| read_snapshot_file(base, file).map(|source| (source, Side::Old)));
        if let Some((source, side)) = location {
            let mut evidence = at(
                path,
                (1, source.lines().count().max(1) as u32),
                "Changed resolution input",
            );
            evidence.side = side;
            related.push(evidence);
        }
    }
}
