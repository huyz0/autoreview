use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::Context;
use autoreview_core::rule_factory::validate_rule_path_id;

use super::catalog::{load_catalog, Binding, Candidate, Catalog, Conditions};
use super::{Entry, Legacy};
use autoreview_schema::{RulePackConfig, RulePackSourceConfig, RulePackTrust};
use serde::Serialize;

fn inside(root: &Path, path: &Path) -> bool {
    path.canonicalize()
        .is_ok_and(|resolved| resolved.starts_with(root))
}

pub(super) fn file_exists(root: &Path, path: &Path) -> bool {
    path.is_file() && inside(root, path)
}

fn children(root: &Path, dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
    match dir.canonicalize() {
        Ok(resolved) => anyhow::ensure!(
            resolved.starts_with(root),
            "artifact directory is outside the repository: {}",
            dir.display()
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err).with_context(|| format!("could not open {}", dir.display())),
    }
    std::fs::read_dir(dir)?
        .map(|entry| Ok(entry?.path()))
        .collect()
}

pub(in crate::commands) fn pattern_status(
    root: &Path,
    candidate_id: &str,
    rule_id: Option<&str>,
) -> &'static str {
    let rules = root.join(".autoreview/rules");
    if let Some(id) = rule_id {
        for status in ["promoted", "shadow", "rejected"] {
            if file_exists(root, &rules.join(status).join(format!("{id}.yaml"))) {
                return status;
            }
        }
    }
    let dir = rules.join("candidates").join(candidate_id);
    if file_exists(root, &dir.join("rejected.json")) {
        "rejected"
    } else if file_exists(root, &dir.join("approved.json")) {
        "approved"
    } else if file_exists(root, &dir.join("rule.yaml")) {
        "pending"
    } else if file_exists(root, &dir.join("seed.json")) {
        "seed"
    } else {
        "saved"
    }
}

pub(in crate::commands) fn skill_status(
    root: &Path,
    aspect: &str,
    proposal_id: &str,
) -> &'static str {
    let skill = root.join(".autoreview/skills").join(aspect);
    let proposals = skill.join("proposals");
    let approval = proposals.join(format!("{proposal_id}.approved.json"));
    if file_exists(root, &approval) {
        if applied_skill_instruction(root, aspect, proposal_id).is_some() {
            return "applied";
        }
        if file_exists(
            root,
            &proposals.join(format!("{proposal_id}.rejected.json")),
        ) {
            return "rejected";
        }
        return "approved";
    }
    if file_exists(
        root,
        &proposals.join(format!("{proposal_id}.rejected.json")),
    ) {
        return "rejected";
    }
    if file_exists(root, &proposals.join(format!("{proposal_id}.md"))) {
        "pending"
    } else {
        "saved"
    }
}

pub(in crate::commands) fn applied_skill_instruction(
    repo: &Path,
    aspect: &str,
    proposal_id: &str,
) -> Option<String> {
    let root = repo.canonicalize().ok()?;
    let skill = root.join(".autoreview/skills").join(aspect);
    let approval = skill
        .join("proposals")
        .join(format!("{proposal_id}.approved.json"));
    let instructions = skill.join("instructions.md");
    if !file_exists(&root, &approval) || !file_exists(&root, &instructions) {
        return None;
    }
    let marker: serde_json::Value = serde_json::from_slice(&std::fs::read(approval).ok()?).ok()?;
    let line = marker["appliedLine"].as_str()?;
    std::fs::read_to_string(instructions)
        .ok()?
        .lines()
        .any(|active| active == line)
        .then(|| line.to_owned())
}

fn saved_status(root: &Path, binding: Option<&Binding>, packs: &[RulePackConfig]) -> &'static str {
    match binding {
        Some(Binding::Pattern {
            candidate_id,
            rule_id,
        }) => pattern_status(root, candidate_id, Some(rule_id)),
        Some(Binding::Skill {
            aspect,
            proposal_id,
        }) => skill_status(root, aspect, proposal_id),
        Some(Binding::RulePack { pack_id, .. }) => packs
            .iter()
            .find(|pack| pack.id == *pack_id)
            .map_or("draft", |pack| trust_status(pack.trust)),
        Some(Binding::Check { .. }) => "linked",
        None => "saved",
    }
}

fn trust_status(trust: RulePackTrust) -> &'static str {
    match trust {
        RulePackTrust::Full => "registered",
        RulePackTrust::Shadow => "shadow",
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GeneratedDraft {
    pub(super) pack_id: String,
    pub(super) rule_id: String,
    pub(super) directory: PathBuf,
    pub(super) evidence: serde_json::Value,
    #[serde(skip)]
    pub(super) category: String,
    #[serde(skip)]
    trust: Option<RulePackTrust>,
    pub(super) status: &'static str,
}

pub(super) fn generated_drafts(repo: &Path) -> anyhow::Result<Vec<GeneratedDraft>> {
    let root = repo.canonicalize()?;
    let configured =
        autoreview_core::load_rule_packs_config(&autoreview_core::rule_packs_config_path(repo))
            .unwrap_or_default();
    let mut drafts = Vec::new();
    for dir in children(&root, &root.join(".autoreview/rules/drafts"))? {
        let files = [
            dir.join("rulepack.yaml"),
            dir.join("rule.yaml"),
            dir.join("evidence.json"),
        ];
        if !files.iter().all(|file| file_exists(&root, file)) {
            continue;
        }
        let manifest: autoreview_schema::RulePackManifest =
            serde_yaml::from_slice(&std::fs::read(&files[0])?)?;
        let rule: serde_yaml::Value = serde_yaml::from_slice(&std::fs::read(&files[1])?)?;
        let Some(rule_id) = rule["id"].as_str() else {
            continue;
        };
        validate_rule_path_id(&manifest.id)?;
        validate_rule_path_id(rule_id)?;
        let evidence = serde_json::from_slice(&std::fs::read(&files[2])?)?;
        let trust = configured.iter().find_map(|pack| {
            let RulePackSourceConfig::Local { path } = &pack.source else {
                return None;
            };
            (pack.id == manifest.id
                && root.join(path).canonicalize().ok() == dir.canonicalize().ok())
            .then_some(pack.trust)
        });
        drafts.push(GeneratedDraft {
            pack_id: manifest.id,
            rule_id: rule_id.into(),
            directory: dir.strip_prefix(&root)?.into(),
            category: rule["category"].as_str().unwrap_or("uncategorized").into(),
            evidence,
            trust,
            status: trust.map_or("draft", trust_status),
        });
    }
    drafts.sort_by(|left, right| left.pack_id.cmp(&right.pack_id));
    Ok(drafts)
}

pub(in crate::commands) fn saved_candidate(repo: &Path, id: &str) -> anyhow::Result<Candidate> {
    validate_rule_path_id(id)?;
    let root = repo.canonicalize()?;
    Ok(read_candidate(&root, id)?
        .with_context(|| format!("no saved invariant '{id}'"))?
        .1)
}

pub(super) fn read_candidate(root: &Path, id: &str) -> anyhow::Result<Option<(String, Candidate)>> {
    let path = root
        .join(".autoreview/invariant-drafts")
        .join(id)
        .join("invariant.json");
    if !file_exists(root, &path) {
        return Ok(None);
    }
    let Catalog {
        revision,
        mut candidates,
        ..
    } = load_catalog(&path)?;
    anyhow::ensure!(
        candidates.len() == 1 && candidates[0].id == id,
        "{} must contain one candidate with ID '{id}'",
        path.display()
    );
    Ok(Some((revision, candidates.remove(0))))
}

pub(in crate::commands) struct SavedCandidate {
    pub(in crate::commands) item: Candidate,
    pub(in crate::commands) revision: String,
    pub(in crate::commands) status: &'static str,
}

pub(in crate::commands) fn saved_candidates(repo: &Path) -> anyhow::Result<Vec<SavedCandidate>> {
    let root = repo.canonicalize()?;
    let mut drafts = None;
    let packs =
        autoreview_core::load_rule_packs_config(&autoreview_core::rule_packs_config_path(&root))
            .unwrap_or_default();
    let mut candidates = Vec::new();
    for dir in children(&root, &root.join(".autoreview/invariant-drafts"))? {
        let id = name(&dir)?;
        let Some((revision, mut item)) = read_candidate(&root, id)? else {
            continue;
        };
        if item.binding.is_none() {
            if drafts.is_none() {
                drafts = Some(generated_drafts(&root)?);
            }
            let mut active = drafts.iter().flatten().filter(|draft| {
                draft.trust.is_some() && draft.evidence["invariantId"].as_str() == Some(id)
            });
            if let Some(draft) = active.next() {
                if active.next().is_some() {
                    candidates.push(SavedCandidate {
                        item,
                        revision,
                        status: "ambiguous",
                    });
                    continue;
                }
                item.binding = Some(Binding::RulePack {
                    pack_id: draft.pack_id.clone(),
                    rule_id: draft.rule_id.clone(),
                });
            }
        }
        let status = saved_status(&root, item.binding.as_ref(), &packs);
        candidates.push(SavedCandidate {
            item,
            revision,
            status,
        });
    }
    candidates.sort_by(|left, right| left.item.id.cmp(&right.item.id));
    Ok(candidates)
}

fn name(path: &Path) -> anyhow::Result<&str> {
    path.file_name()
        .and_then(|name| name.to_str())
        .with_context(|| format!("invalid artifact name: {}", path.display()))
}

fn legacy_rule(root: &Path, dir: &Path, id: &str) -> anyhow::Result<Option<Legacy>> {
    let rule_path = dir.join("rule.yaml");
    let seed_path = dir.join("seed.json");
    let has_rule = file_exists(root, &rule_path);
    if !has_rule && !file_exists(root, &seed_path) {
        return Ok(None);
    }
    let file = if has_rule { rule_path } else { seed_path };
    let data: serde_yaml::Value =
        serde_yaml::from_slice(&std::fs::read(&file)?).unwrap_or_default();
    let rule_id = data["id"]
        .as_str()
        .filter(|id| validate_rule_path_id(id).is_ok());
    let patterns = |key: &str| {
        data[key]
            .as_sequence()
            .into_iter()
            .flatten()
            .filter_map(|value| value.as_str().map(str::to_owned))
            .collect()
    };
    let conditions = (has_rule && data.is_mapping()).then(|| Conditions {
        paths: patterns("files"),
        exclude_paths: patterns("ignores"),
        languages: data["language"]
            .as_str()
            .map(str::to_owned)
            .into_iter()
            .collect(),
        inferred: false,
    });
    let evidence = dir.join("evidence.md");
    Ok(Some(Legacy {
        id: format!("rule:{id}"),
        title: data["message"]
            .as_str()
            .or(rule_id)
            .unwrap_or(id)
            .to_string(),
        category: data["category"]
            .as_str()
            .unwrap_or("uncategorized")
            .to_string(),
        verifier: "deterministic",
        status: pattern_status(root, id, rule_id),
        file,
        evidence: file_exists(root, &evidence).then_some(evidence),
        binding: rule_id.map(|rule_id| Binding::Pattern {
            candidate_id: id.to_string(),
            rule_id: rule_id.to_string(),
        }),
        conditions,
    }))
}

pub(super) fn load_saved(repo: &Path) -> anyhow::Result<BTreeMap<String, Entry>> {
    let root = repo.canonicalize()?;
    let base = root.join(".autoreview");
    let mut entries = BTreeMap::new();
    let mut targets = BTreeSet::new();
    for SavedCandidate {
        item,
        revision,
        status,
    } in saved_candidates(&root)?
    {
        if let Some(key) = item.binding.as_ref().and_then(Binding::target_key) {
            targets.insert(key);
        }
        entries.insert(
            item.id.clone(),
            Entry::Candidate {
                item,
                revision,
                status,
            },
        );
    }
    for dir in children(&root, &base.join("invariant-drafts"))? {
        if !dir.is_dir() || !inside(&root, &dir) {
            continue;
        }
        let id = name(&dir)?;
        if !entries.contains_key(id) {
            let file = dir.join("evidence.md");
            if file_exists(&root, &file) {
                entries.insert(
                    id.to_string(),
                    Entry::Legacy(Legacy {
                        id: id.to_string(),
                        title: id.to_string(),
                        category: "uncategorized".into(),
                        verifier: "unknown",
                        status: "saved",
                        file,
                        evidence: None,
                        binding: None,
                        conditions: None,
                    }),
                );
            }
        }
    }
    for draft in generated_drafts(&root)? {
        let id = format!("draft:{}", draft.pack_id);
        let directory = root.join(draft.directory);
        entries.insert(
            id.clone(),
            Entry::Legacy(Legacy {
                id,
                title: draft.rule_id.clone(),
                category: draft.category,
                verifier: "deterministic",
                status: draft.status,
                file: directory.join("rule.yaml"),
                evidence: Some(directory.join("evidence.json")),
                binding: Some(Binding::RulePack {
                    pack_id: draft.pack_id,
                    rule_id: draft.rule_id,
                }),
                conditions: None,
            }),
        );
    }
    for dir in children(&root, &base.join("rules/candidates"))? {
        let id = name(&dir)?;
        if targets.contains(&format!("rule:{id}")) {
            continue;
        }
        if let Some(item) = legacy_rule(&root, &dir, id)? {
            entries.insert(item.id.clone(), Entry::Legacy(item));
        }
    }
    for skill in children(&root, &base.join("skills"))? {
        if !skill.is_dir() || !inside(&root, &skill) {
            continue;
        }
        let aspect = name(&skill)?;
        for path in children(&root, &skill.join("proposals"))? {
            if path.extension().is_none_or(|ext| ext != "md") || !file_exists(&root, &path) {
                continue;
            }
            let proposal_id = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .context("invalid skill proposal filename")?;
            let id = format!("skill:{aspect}:{proposal_id}");
            if !targets.contains(&id) {
                let binding = Binding::Skill {
                    aspect: aspect.to_string(),
                    proposal_id: proposal_id.to_string(),
                };
                entries.insert(
                    id.clone(),
                    Entry::Legacy(Legacy {
                        id,
                        title: proposal_id.to_string(),
                        category: aspect.to_string(),
                        verifier: "agent",
                        status: skill_status(&root, aspect, proposal_id),
                        file: path,
                        evidence: None,
                        binding: Some(binding),
                        conditions: None,
                    }),
                );
            }
        }
    }
    Ok(entries)
}
