use std::collections::BTreeMap;
use std::path::Path;

use autoreview_core::rule_factory::validate_rule_path_id;
use autoreview_schema::ReviewReport;
use serde_json::{json, Value};

use super::acceptance;
use super::catalog::{load_catalog, Binding};
use super::saved::{file_exists, generated_drafts, load_saved};
use super::Entry;

mod server;
pub(in crate::commands) use server::serve_web;

enum Approval {
    Invariant { id: String, version: String },
    Rule(String),
    Skill(String),
    Pack(String),
}

impl Approval {
    fn apply(self, root: &Path) -> anyhow::Result<()> {
        use crate::commands::{rules, skills};
        match self {
            Self::Invariant { id, version } => acceptance::accept(root, &id, Some(&version)),
            Self::Rule(id) => rules::run_rules_review(root, Some(id), None, None),
            Self::Skill(id) => skills::run_skills_review(root, Some(id), None, None),
            Self::Pack(path) => rules::run_rules_packs_add(root, &path, true),
        }
    }
}

type Approvals = BTreeMap<String, Approval>;

fn register(
    approvals: &mut Option<Approvals>,
    item: &mut Value,
    evidence: &Value,
    action: Approval,
) -> anyhow::Result<()> {
    if let Some(approvals) = approvals {
        let id = match &action {
            Approval::Invariant { id, version } => {
                acceptance::digest(&json!(["invariant", id, version]))?
            }
            _ => acceptance::digest(&json!([item, evidence]))?,
        };
        item["action"] = id.clone().into();
        approvals.insert(id, action);
    }
    Ok(())
}

pub(in crate::commands) fn export_web(
    output: &Path,
    report: Option<&ReviewReport>,
    inventory: Option<&Path>,
    catalog: Option<&Path>,
) -> anyhow::Result<()> {
    let data = collect(report, inventory, catalog, &mut None)?;
    crate::render::web::write(output, &data)?;
    println!("HTML report written to {}", output.display());
    Ok(())
}

fn collect(
    report: Option<&ReviewReport>,
    inventory: Option<&Path>,
    catalog: Option<&Path>,
    approvals: &mut Option<Approvals>,
) -> anyhow::Result<Value> {
    let mut candidates = BTreeMap::new();
    let mut checks = Vec::new();
    let mut coverage = Vec::new();
    if let Some(path) = catalog {
        let catalog = load_catalog(path)?;
        coverage = catalog.source_coverage;
        for item in catalog.candidates {
            candidates.insert(
                item.id.clone(),
                json!({"candidate": item, "status": "preview", "revision": catalog.revision}),
            );
        }
    }
    if let Some(repo) = inventory {
        let root = repo.canonicalize()?;
        for (id, entry) in load_saved(&root)? {
            match entry {
                Entry::Candidate {
                    item,
                    revision,
                    status,
                } => {
                    if let Some(binding) = &item.binding {
                        let definition = bound_definition(&root, binding, status)?;
                        checks.push(local_check(binding, status, definition, approvals)?);
                    }
                    let state = acceptance::status(&root, &item, &revision)?;
                    let version = state["version"].as_str().unwrap().to_owned();
                    let pending = state["status"] != "accepted";
                    let mut view = json!({"candidate": item, "revision": revision, "status": status, "acceptance": state});
                    if pending {
                        register(
                            approvals,
                            &mut view,
                            &Value::Null,
                            Approval::Invariant {
                                id: id.clone(),
                                version,
                            },
                        )?;
                    }
                    candidates.insert(id, view);
                }
                Entry::Legacy(item) if !id.starts_with("draft:") => {
                    if let Some(binding) = &item.binding {
                        checks.push(local_check(
                            binding,
                            item.status,
                            Some(std::fs::read_to_string(&item.file)?),
                            approvals,
                        )?);
                    }
                }
                Entry::Legacy(_) => {}
            }
        }
        for draft in generated_drafts(&root)? {
            let expected = format!(".autoreview/rules/drafts/{}", draft.pack_id);
            let pending = draft.status == "draft" && draft.directory == Path::new(&expected);
            let approval =
                pending.then(|| format!("autoreview rules packs add --shadow {expected}"));
            let directory = root.join(draft.directory);
            let mut view = json!({
                "binding": Binding::RulePack { pack_id: draft.pack_id, rule_id: draft.rule_id },
                "status": draft.status,
                "category": draft.category,
                "definition": std::fs::read_to_string(directory.join("rule.yaml"))?,
                "evidence": draft.evidence,
                "approval": approval,
            });
            if pending && approvals.is_some() && own_draft_files(&root, &directory)? {
                let manifest = std::fs::read_to_string(directory.join("rulepack.yaml"))?;
                register(
                    approvals,
                    &mut view,
                    &manifest.into(),
                    Approval::Pack(expected),
                )?;
            }
            checks.push(view);
        }
    }
    let run = report.map(|report| {
        json!({
            "id": report.run_id,
            "commits": report.target.commits,
            "headRef": report.target.head_ref,
            "baseRef": report.target.base_ref,
            "gate": report.summary.gate,
            "findings": report.findings,
            "suppressed": report.suppressed,
            "verdicts": report.invariant_verdicts,
            "coverage": report.analysis_coverage,
            "warnings": report.analyzer_warnings,
        })
    });
    Ok(
        json!({"run": run, "invariants": candidates.into_values().collect::<Vec<_>>(), "checks": checks, "coverage": coverage}),
    )
}

fn own_draft_files(root: &Path, directory: &Path) -> anyhow::Result<bool> {
    if !directory.symlink_metadata()?.is_dir() || !directory.canonicalize()?.starts_with(root) {
        return Ok(false);
    }
    let files = std::fs::read_dir(directory)?.collect::<Result<Vec<_>, _>>()?;
    for entry in &files {
        if !entry.file_type()?.is_file()
            || !["rule.yaml", "rulepack.yaml", "evidence.json"]
                .iter()
                .any(|name| entry.file_name() == *name)
        {
            return Ok(false);
        }
    }
    Ok(files.len() == 3)
}

fn bound_definition(
    root: &Path,
    binding: &Binding,
    status: &str,
) -> anyhow::Result<Option<String>> {
    let path = match binding {
        Binding::Pattern { rule_id, .. }
            if matches!(status, "shadow" | "promoted" | "rejected") =>
        {
            root.join(format!(".autoreview/rules/{status}/{rule_id}.yaml"))
        }
        Binding::Pattern { candidate_id, .. } => root.join(format!(
            ".autoreview/rules/candidates/{candidate_id}/rule.yaml"
        )),
        Binding::Skill {
            aspect,
            proposal_id,
        } => root.join(format!(
            ".autoreview/skills/{aspect}/proposals/{proposal_id}.md"
        )),
        Binding::RulePack { .. } | Binding::Check { .. } => return Ok(None),
    };
    file_exists(root, &path)
        .then(|| std::fs::read_to_string(path))
        .transpose()
        .map_err(Into::into)
}

fn local_check(
    binding: &Binding,
    status: &str,
    definition: Option<String>,
    approvals: &mut Option<Approvals>,
) -> anyhow::Result<Value> {
    let (command, action) = match (binding, status) {
        (Binding::Pattern { candidate_id, .. }, "pending")
            if validate_rule_path_id(candidate_id).is_ok() =>
        {
            (
                Some(format!("autoreview rules review --approve {candidate_id}")),
                Some(Approval::Rule(candidate_id.clone())),
            )
        }
        (
            Binding::Skill {
                aspect,
                proposal_id,
            },
            "pending",
        ) if validate_rule_path_id(aspect).is_ok()
            && validate_rule_path_id(proposal_id).is_ok() =>
        {
            (
                Some(format!(
                    "autoreview skills review --approve {aspect}:{proposal_id}"
                )),
                Some(Approval::Skill(format!("{aspect}:{proposal_id}"))),
            )
        }
        _ => (None, None),
    };
    let mut view = json!({"binding": binding, "status": status, "definition": definition, "approval": command});
    let actionable = definition.as_deref().is_some_and(|content| {
        !matches!(binding, Binding::Skill { .. })
            || crate::commands::skills::extract_drafted_line(content).is_some()
    });
    if actionable {
        if let Some(action) = action {
            register(approvals, &mut view, &Value::Null, action)?;
        }
    }
    Ok(view)
}
