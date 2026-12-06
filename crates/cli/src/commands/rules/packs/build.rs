use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, ensure};
use autoreview_core::rule_factory::mine_from_code::{
    CallPairConvention, mine_go_call_pair_conventions,
};
use autoreview_core::rule_factory::validate_rule_path_id;
use autoreview_schema::RulePackManifest;

use super::super::{CODE_MINE_MIN_CONSISTENCY, CODE_MINE_MIN_OCCURRENCES};
use super::{report_validation_errors, validate_pack};

pub fn run(
    repo: &Path,
    scans: &[PathBuf],
    pairs: &[String],
    destination: Option<(&str, &Path)>,
    version: &str,
) -> anyhow::Result<()> {
    let roots: BTreeSet<_> = if scans.is_empty() {
        BTreeSet::from([scan_root(repo)?])
    } else {
        scans.iter().map(|path| scan_root(path)).collect::<anyhow::Result<_>>()?
    };
    let root_paths: Vec<_> = roots.iter().map(PathBuf::as_path).collect();
    let candidates = mine_go_call_pair_conventions(
        &root_paths, CODE_MINE_MIN_OCCURRENCES, CODE_MINE_MIN_CONSISTENCY,
    );
    let Some((id, output)) = destination else {
        if candidates.is_empty() {
            println!("No Go call pairs met the evidence threshold.");
        }
        for candidate in candidates {
            println!(
                "{}:{}  {}/{} nearby occurrences",
                candidate.call_a, candidate.call_b,
                candidate.co_occurrences, candidate.occurrences_of_a,
            );
        }
        return Ok(());
    };

    validate_rule_path_id(id)?;
    ensure!(!version.trim().is_empty(), "pack version cannot be empty");
    let selected = select_pairs(&candidates, pairs)?;
    write_pack(output, id, version, &selected)?;
    println!(
        "Built draft rule pack '{id}' at {} with {} rule(s).",
        output.display(), selected.len()
    );
    println!("Review and test the generated rules before adding the pack with --shadow.");
    Ok(())
}

fn scan_root(path: &Path) -> anyhow::Result<PathBuf> {
    let root = path.canonicalize().with_context(|| format!("open scan root {}", path.display()))?;
    ensure!(root.is_dir(), "scan root {} is not a directory", root.display());
    Ok(root)
}

fn select_pairs<'a>(
    candidates: &'a [CallPairConvention],
    pairs: &[String],
) -> anyhow::Result<Vec<&'a CallPairConvention>> {
    let requested: BTreeSet<_> = pairs.iter().collect();
    requested.into_iter().map(|pair| {
        let (after, unless) = pair.split_once(':').context("expected --pair AFTER:UNLESS")?;
        candidates.iter().find(|candidate| candidate.call_a == after && candidate.call_b == unless)
            .with_context(|| format!(
                "Go call pair '{pair}' did not meet the evidence threshold of {} occurrences and {:.0}% nearby matches",
                CODE_MINE_MIN_OCCURRENCES, CODE_MINE_MIN_CONSISTENCY * 100.0,
            ))
    }).collect()
}

fn write_pack(
    output: &Path,
    id: &str,
    version: &str,
    selected: &[&CallPairConvention],
) -> anyhow::Result<()> {
    ensure!(output.symlink_metadata().is_err(), "output {} already exists", output.display());
    let parent = output.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let staging = tempfile::tempdir_in(parent).with_context(|| format!("stage pack in {}", parent.display()))?;
    let manifest = RulePackManifest {
        id: id.to_owned(),
        version: version.to_owned(),
        description: "Draft Go call-sequence rules mined from local code.".to_owned(),
    };
    fs::write(staging.path().join("rulepack.yaml"), serde_yaml::to_string(&manifest)?)?;

    let mut names = BTreeSet::new();
    let mut evidence = Vec::new();
    for pair in selected {
        let after = &pair.call_a;
        let unless = &pair.call_b;
        let rule_id = format!("{id}-go-{after}-{unless}");
        validate_rule_path_id(&rule_id)?;
        ensure!(names.insert(rule_id.to_ascii_lowercase()), "duplicate rule file for '{rule_id}'");
        let rule = serde_json::json!({
            "id": rule_id,
            "language": "Go",
            "category": "correctness",
            "severity": "info",
            "kind": "call-sequence",
            "message": format!("Review whether {after} should be followed by {unless} before this return."),
            "after": [{"call": after}],
            "unless": [{"call": unless}],
            "checkBeforeReturn": true
        });
        fs::write(staging.path().join(format!("{rule_id}.yaml")), serde_yaml::to_string(&rule)?)?;
        evidence.push(serde_json::json!({
            "ruleId": rule_id,
            "after": after,
            "unless": unless,
            "occurrences": pair.occurrences_of_a,
            "nearbyMatches": pair.co_occurrences
        }));
    }
    fs::write(
        staging.path().join("scan-evidence.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "method": "nearby Go method-name co-occurrence",
            "rules": evidence
        }))?,
    )?;
    let (_, checks) = validate_pack(staging.path())?;
    report_validation_errors(staging.path(), &checks.errors)?;
    fs::rename(staging.path(), output).with_context(|| format!("publish pack to {}", output.display()))?;
    Ok(())
}
