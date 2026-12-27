//! The test that `autoreview fix` writes for a finding that has none, so that
//! its fix can come out `verified`. One that reproduced the finding is saved
//! beside the fix, for `autoreview apply` and the next `autoreview fix`.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context;
use autoreview_core::execution::fix::is_test_file;
use autoreview_core::execution::repro::{self, ReproOptions, ReproStatus, Reproduction};
use autoreview_core::execution::setup::Setups;
use autoreview_core::execution::{ExecutionEnv, TestLanguage};
use autoreview_core::agents::claude_code::AgentBackend;
use autoreview_schema::{Finding, FindingSourceKind, Severity};

/// Turns the test writer gets to read code before answering.
pub(crate) const WRITER_TURNS: u32 = 12;

fn saved_at(run_dir: &Path, finding_id: &str) -> PathBuf {
    run_dir.join("fixes").join(format!("{finding_id}.test.json"))
}

fn is_inconclusive(finding: &Finding) -> bool {
    Reproduction::of(finding).is_none_or(|earlier| earlier.status == ReproStatus::Inconclusive)
}

/// Gives `finding`, from the report in `run_dir`, the test that `write_test`
/// saved for it later, unless the report has a result of its own.
pub(crate) fn take_saved_test(run_dir: &Path, finding: &mut Finding) -> anyhow::Result<()> {
    let path = saved_at(run_dir, &finding.id);
    if !is_inconclusive(finding) || !path.exists() {
        return Ok(());
    }
    let cannot_read = || format!("cannot read {}", path.display());
    let saved: Reproduction = serde_json::from_slice(&std::fs::read(&path).with_context(cannot_read)?).with_context(cannot_read)?;
    repro::attach(finding, &saved);
    Ok(())
}

/// Says what to do if the test that turned a fix down is a saved one, which can
/// be wrong.
pub(crate) fn note_failed_test(run_dir: &Path, finding_id: &str) {
    let path = saved_at(run_dir, finding_id);
    if path.exists() {
        println!("  If the test is wrong, delete {} and use `autoreview fix {finding_id} --no-test`.", path.display());
    }
}

/// Whether a test could tell more about `finding`. That a rule doesn't fire any
/// more is checked without one, and a test that passed on the code of the
/// finding would most likely do so again.
pub(crate) fn needs_test(finding: &Finding) -> bool {
    finding.source.kind == FindingSourceKind::Agent
        && finding.severity != Severity::Info
        // It gets no fix.
        && !is_test_file(&finding.location.path)
        && TestLanguage::for_path(&finding.location.path).is_some()
        && is_inconclusive(finding)
}

pub(crate) struct Models {
    pub writer: String,
    pub judge: String,
}

/// Writes a test for `finding` and runs it on the merge base and the head that
/// `env` is for. If it reproduces the finding, `finding` gets it and it is saved
/// in `run_dir`. Otherwise the fix goes on without one.
pub(crate) fn write_test(env: &ExecutionEnv, backend: &dyn AgentBackend, models: &Models, diff: &str, run_dir: &Path, finding: &mut Finding) -> anyhow::Result<()> {
    println!("  writing a test that shows the finding...");
    if let Some(problem) = Setups::new(env).problem(env, &finding.location.path) {
        println!("  ? no test: {problem}");
        return Ok(());
    }
    let config = &env.config;
    let runs = 2 * config.flake_runs.max(1) + config.repair_rounds + 1;
    // The base may have to be built too.
    let limit = config.run_timeout_sec * u64::from(runs) + config.setup_timeout_sec.max(config.run_timeout_sec);
    let options = ReproOptions {
        writer_model: &models.writer,
        judge_model: &models.judge,
        max_turns: WRITER_TURNS,
        deadline: Some(Instant::now() + Duration::from_secs(limit)),
    };
    let run = repro::reproduce(backend, env, finding, diff, &options);
    let cost = run.usage.usd.map(|usd| format!(" (${usd:.2})")).unwrap_or_default();
    let result = &run.reproduction;
    let marker = match result.status {
        ReproStatus::Reproduced => "✓ reproduced",
        ReproStatus::NotReproduced => "· not reproduced",
        ReproStatus::Inconclusive => "? inconclusive",
    };
    println!("  {marker}: {}{cost}", result.reason);
    if result.status != ReproStatus::Reproduced {
        return Ok(());
    }
    let path = saved_at(run_dir, &finding.id);
    std::fs::create_dir_all(run_dir.join("fixes"))?;
    std::fs::write(&path, serde_json::to_vec_pretty(result)?)?;
    println!("  test: {} (`autoreview apply {} --keep-test` adds it)", path.display(), finding.id);
    repro::attach(finding, result);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn finding(changes: serde_json::Value) -> Finding {
        let mut finding = json!({
            "id": "f1", "fingerprints": {"primary": "p"}, "source": {"kind": "agent", "tool": "t"},
            "category": "security", "severity": "low", "confidence": 0.5, "title": "t", "message": "m",
            "location": {"path": "a.py", "range": {"startLine": 1}, "snippet": "", "side": "new"}
        });
        finding.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
        serde_json::from_value(finding).unwrap()
    }

    fn tested(status: &str, reason: &str) -> serde_json::Value {
        json!({"meta": {"reproduction": {"status": status, "reason": reason, "attempts": 1}}})
    }

    #[test]
    fn only_findings_that_a_test_can_show_get_one() {
        let at = |path: &str| json!({"location": {"path": path, "range": {"startLine": 1}, "snippet": "", "side": "new"}});
        for (changes, wanted) in [
            (json!({}), true),
            (tested("inconclusive", ""), true),
            (tested("not_reproduced", ""), false),
            (tested("reproduced", ""), false),
            (json!({"severity": "info"}), false),
            (json!({"source": {"kind": "analyzer", "tool": "t", "ruleId": "r"}}), false),
            (at("a.yaml"), false),
            (at("tests/test_a.py"), false),
        ] {
            assert_eq!(needs_test(&finding(changes.clone())), wanted, "{changes}");
        }
    }

    #[test]
    fn a_saved_test_is_taken_unless_the_report_has_a_result() {
        for (changes, saved, reason) in [
            (json!({}), false, None),
            (json!({}), true, Some("saved")),
            (tested("inconclusive", "own"), true, Some("saved")),
            (tested("not_reproduced", "own"), true, Some("own")),
            (tested("reproduced", "own"), true, Some("own")),
        ] {
            let dir = tempfile::tempdir().unwrap();
            if saved {
                std::fs::create_dir(dir.path().join("fixes")).unwrap();
                let test = &tested("reproduced", "saved")["meta"]["reproduction"];
                std::fs::write(saved_at(dir.path(), "f1"), test.to_string()).unwrap();
            }
            let mut finding = finding(changes.clone());
            take_saved_test(dir.path(), &mut finding).unwrap();
            assert_eq!(Reproduction::of(&finding).map(|test| test.reason).as_deref(), reason, "{changes} {saved}");
        }
    }
}
