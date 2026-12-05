mod configuration;
mod evidence;
mod source;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use anyhow::{Context, Result};
use autoreview_schema::{
    AgentFinding, FindingSource, FindingSourceKind, Location, LocationRange, Severity, Side,
    SpringReviewConfig, SpringRuleFamily,
};

use crate::FileChange;
use source::Origin;

use super::artifact_policy::Rule as EvidenceRule;

pub(super) const REACTOR_REPLAY: EvidenceRule = EvidenceRule {
    id: "spring-reactor-retry-replays-external-write",
    category: "correctness",
    subcategory: "persistence.data-integrity",
    tool: "autoreview-spring",
    title: "Reactor retry can replay a non-idempotent external write",
    reference: "https://projectreactor.io/docs/core/release/reference/coreFeatures/error-handling.html#_retrying",
    enabled_by: "spring.evidenceFile",
};

pub(super) const GRADLE_ORIGIN: EvidenceRule = EvidenceRule {
    id: "gradle-internal-dependency-origin-regression",
    category: "security",
    subcategory: "supply-chain.dependency-resolution",
    tool: "autoreview-spring",
    title: "Internal Gradle dependency resolves from an unapproved origin",
    reference: "https://docs.gradle.org/current/userguide/filtering_repository_content.html",
    enabled_by: "spring.evidenceFile",
};

pub(super) const ARCHIVE_BUDGET: EvidenceRule = EvidenceRule {
    id: "jvm-archive-extraction-exceeds-aggregate-budget",
    category: "security",
    subcategory: "resource-limits.decompression",
    tool: "autoreview-spring",
    title: "Archive extraction accepts more than its declared aggregate budget",
    reference: "https://commons.apache.org/proper/commons-compress/examples.html#Statistics",
    enabled_by: "spring.evidenceFile",
};

pub(super) const JDBC_BATCH_SENTINEL: EvidenceRule = EvidenceRule {
    id: "jvm-jdbc-batch-success-sentinel-treated-as-failure",
    category: "correctness",
    subcategory: "persistence.data-integrity",
    tool: "autoreview-spring",
    title: "JDBC batch success without a row count is treated as execution failure",
    reference: "https://docs.oracle.com/en/java/javase/21/docs/api/java.sql/java/sql/Statement.html#SUCCESS_NO_INFO",
    enabled_by: "spring.evidenceFile",
};

const MAX_BLOB: u64 = 1024 * 1024;
const MAX_TOTAL: u64 = 16 * MAX_BLOB;

#[derive(Default)]
pub struct SpringAnalysis {
    pub findings: Vec<AgentFinding>,
    pub warnings: Vec<String>,
}

pub fn pack_applies(id: &str, changes: &[FileChange], config: &SpringReviewConfig) -> bool {
    if !is_spring_pack(id) {
        return true;
    }
    changes.iter().any(|change| {
        let path = change.path.as_str();
        matches!(
            autoreview_langsupport::language_for_path(Path::new(path)),
            Some(autoreview_langsupport::Language::Java | autoreview_langsupport::Language::Kotlin)
        ) && (config.modules.is_empty()
            || config.modules.iter().any(|module| in_module(path, module)))
    })
}

pub fn pack_exclusions(
    paths: &[String],
    config: &SpringReviewConfig,
    packs: &[crate::rule_packs::ResolvedRulePack],
) -> HashMap<String, Vec<String>> {
    if config.modules.is_empty() || !packs.iter().any(|pack| is_spring_pack(&pack.id)) {
        return HashMap::new();
    }
    let excluded = paths
        .iter()
        .filter(|path| !config.modules.iter().any(|module| in_module(path, module)))
        .cloned()
        .collect::<Vec<_>>();
    packs
        .iter()
        .filter(|pack| is_spring_pack(&pack.id))
        .map(|pack| (pack.id.clone(), excluded.clone()))
        .collect()
}

fn is_spring_pack(id: &str) -> bool {
    matches!(id, "spring" | "spring-web-security-policy")
}

pub fn specialist_path_applies(path: &str, config: &SpringReviewConfig) -> bool {
    (config.modules.is_empty() || config.modules.iter().any(|module| in_module(path, module)))
        && (matches!(
            autoreview_langsupport::language_for_path(Path::new(path)),
            Some(autoreview_langsupport::Language::Java | autoreview_langsupport::Language::Kotlin)
        ) || (configuration::resource_root(path).is_some()
            && configuration::is_application_config(path)))
}

pub fn is_spring_finding(tool: &str, rule_id: Option<&str>) -> bool {
    matches!(
        tool,
        "autoreview-spring" | "autoreview-spring-actuator" | "autoreview-spring-session-policy"
    ) || rule_id
        .is_some_and(|id| id.starts_with("java-spring-") || id.starts_with("kotlin-spring-"))
}

pub fn prefer_typed_findings(patterns: &mut Vec<AgentFinding>, comparisons: &[AgentFinding]) {
    let explained = comparisons
        .iter()
        .filter(|finding| {
            finding.source.tool == "autoreview-spring"
                && finding.source.rule_id.as_deref() == Some("spring-transactional-self-invocation")
        })
        .map(|finding| {
            (
                finding.location.path.clone(),
                finding.location.range.start_line,
            )
        })
        .collect::<BTreeSet<_>>();
    if !explained.is_empty() {
        patterns.retain(|finding| {
            !matches!(
                finding.source.rule_id.as_deref(),
                Some(
                    "java-spring-aop-explicit-self-invocation"
                        | "kotlin-spring-aop-explicit-self-invocation"
                )
            ) || !explained.contains(&(
                finding.location.path.clone(),
                finding.location.range.start_line,
            ))
        });
    }
}

fn in_module(path: &str, module: &str) -> bool {
    if module == "." {
        path.starts_with("src/")
    } else {
        path.strip_prefix(module)
            .is_some_and(|suffix| suffix.starts_with('/'))
    }
}

fn evidence_input(path: &str, config: &SpringReviewConfig) -> bool {
    evidence::eligible_path(path)
        && (config.modules.is_empty()
            || config.modules.iter().any(|module| in_module(path, module))
            || matches!(
                path,
                "pom.xml"
                    | "build.gradle"
                    | "build.gradle.kts"
                    | "settings.gradle"
                    | "settings.gradle.kts"
                    | "gradle/libs.versions.toml"
                    | "gradle.lockfile"
            ))
}

/// Defer Git reads and CI artifact parsing until their respective inputs changed.
pub fn analyze_spring(
    repo: &Path,
    source_root: &Path,
    base: &str,
    head: &str,
    changes: &[FileChange],
    config: &SpringReviewConfig,
) -> Result<SpringAnalysis> {
    if !config.enabled {
        return Ok(SpringAnalysis::default());
    }
    let changed: BTreeSet<_> = changes
        .iter()
        .flat_map(|file| std::iter::once(file.path.as_str()).chain(file.old_path.as_deref()))
        .collect();
    let mut roots = BTreeMap::new();
    for path in changed
        .iter()
        .filter(|_| config.enables(SpringRuleFamily::Configuration))
    {
        if let Some((module, root)) = configuration::resource_root(path) {
            let selected = if config.modules.is_empty() {
                configuration::is_application_config(path)
                    || configuration::has_application_config(source_root, &root)
            } else {
                config.modules.iter().any(|configured| configured == module)
            };
            if selected {
                roots.insert(module.to_owned(), root);
            }
        }
    }
    let artifact = config
        .evidence_file
        .as_deref()
        .filter(|_| {
            config.families.as_ref().is_none_or(|families| {
                families
                    .iter()
                    .any(|family| *family != SpringRuleFamily::Configuration)
            })
        })
        .filter(|_| changed.iter().any(|path| evidence_input(path, config)));
    if roots.is_empty() && artifact.is_none() {
        return Ok(SpringAnalysis::default());
    }
    let resolved_base = Command::new("git")
        .current_dir(repo)
        .args(["merge-base", base, head])
        .output()
        .context("could not read Spring review merge base")?;
    anyhow::ensure!(
        resolved_base.status.success(),
        "could not resolve Spring review merge base"
    );
    let merge_base = std::str::from_utf8(&resolved_base.stdout)?.trim();
    let mut result = SpringAnalysis::default();
    if roots.len() > 32 {
        result
            .warnings
            .push("Spring configuration module limit exceeded (32 affected modules)".to_owned());
    } else if !roots.is_empty() {
        match SnapshotFiles::open(repo) {
            Ok(mut snapshots) => {
                let (findings, warnings) = configuration::analyze(
                    &mut snapshots,
                    merge_base,
                    head,
                    &roots,
                    &changed,
                    config,
                );
                result.findings.extend(findings);
                result.warnings.extend(warnings);
            }
            Err(err) => result.warnings.push(err.to_string()),
        }
    }
    if let Some(path) = artifact {
        match evidence::analyze(repo, path, merge_base, head, &changed, config) {
            Ok((findings, warnings)) => {
                result.findings.extend(findings);
                result.warnings.extend(warnings);
            }
            Err(err) => result.warnings.push(err.to_string()),
        }
    }
    Ok(result)
}

fn finding(
    id: &str,
    category: &str,
    message: &str,
    primary: (&Origin, Side),
    cause: Option<(&Origin, Side)>,
    scope: (&str, &str),
) -> AgentFinding {
    let (origin, side) = primary;
    let (module, profile) = scope;
    let location = |origin: &Origin, side| Location {
        path: origin.path.clone(),
        range: LocationRange {
            start_line: origin.line,
            ..Default::default()
        },
        // Preserve the origin without copying a potentially sensitive property value.
        snippet: String::new(),
        side,
    };
    AgentFinding {
        source: FindingSource {
            kind: FindingSourceKind::Analyzer,
            tool: "autoreview-spring".to_owned(),
            rule_id: Some(id.to_owned()),
            aspect: None,
            backend: None,
        },
        category: category.to_owned(),
        severity: Severity::Medium,
        confidence: 1.0,
        title: id.replace('-', " "),
        message: message.to_owned(),
        location: location(origin, side),
        related_locations: cause
            .filter(|(other, other_side)| *other != origin || *other_side != side)
            .map(|(other, other_side)| vec![location(other, other_side)]),
        suggestion: None,
        tags: None,
        meta: Some(HashMap::from([
            ("module".to_owned(), module.into()),
            ("profile".to_owned(), profile.into()),
        ])),
        suggested_patch: None,
    }
}

fn add_related(item: &mut AgentFinding, origin: &Origin, side: Side) {
    let matches = |location: &autoreview_schema::Location| {
        location.path == origin.path
            && location.range.start_line == origin.line
            && location.side == side
    };
    if matches(&item.location) {
        return;
    }
    let locations = item.related_locations.get_or_insert_with(Vec::new);
    if !locations.iter().any(matches) {
        locations.push(autoreview_schema::Location {
            path: origin.path.clone(),
            range: autoreview_schema::LocationRange {
                start_line: origin.line,
                ..Default::default()
            },
            snippet: String::new(),
            side,
        });
    }
}

struct SnapshotFiles {
    git: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    remaining: u64,
}

impl SnapshotFiles {
    fn open(repo: &Path) -> Result<Self> {
        let mut git = Command::new("git")
            .current_dir(repo)
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("could not start Git blob reader for Spring")?;
        let input = git.stdin.take().unwrap();
        let output = BufReader::new(git.stdout.take().unwrap());
        Ok(Self {
            git,
            input: Some(input),
            output,
            remaining: MAX_TOTAL,
        })
    }

    fn read(&mut self, commit: &str, path: &str) -> Result<Option<String>> {
        anyhow::ensure!(
            !path.contains(['\n', '\r', '\0']),
            "unsupported tracked configuration path"
        );
        let input = self
            .input
            .as_mut()
            .context("configuration blob reader reached its limit")?;
        writeln!(input, "{commit}:{path}")?;
        input.flush()?;
        let mut header = String::new();
        self.output.read_line(&mut header)?;
        if header.trim_end().ends_with(" missing") {
            return Ok(None);
        }
        let mut fields = header.split_whitespace();
        let (Some(_), Some("blob"), Some(size)) = (fields.next(), fields.next(), fields.next())
        else {
            self.cancel();
            anyhow::bail!("unexpected Git response for a configuration file");
        };
        let size: u64 = size.parse()?;
        if size > MAX_BLOB || size > self.remaining {
            self.cancel();
            anyhow::bail!("configuration file exceeds the Spring review byte budget");
        }
        self.remaining -= size;
        let mut bytes = vec![0; size as usize + 1];
        self.output.read_exact(&mut bytes)?;
        anyhow::ensure!(bytes.pop() == Some(b'\n'), "incomplete Git blob response");
        Ok(Some(String::from_utf8(bytes)?))
    }

    fn cancel(&mut self) {
        self.input.take();
        let _ = self.git.kill();
    }
}

impl Drop for SnapshotFiles {
    fn drop(&mut self) {
        self.cancel();
        let _ = self.git.wait();
    }
}
