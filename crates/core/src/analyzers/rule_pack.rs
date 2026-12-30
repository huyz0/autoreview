//! Shared plumbing between `ast_grep.rs`'s builtin-pack pathway and
//! `shadow_rules.rs`'s repo-local pathway — both write rule YAML files into
//! a fresh tempdir and invoke the same `ast-grep scan --config ... --json`
//! subprocess shape; this is that shared half. The tree-walk that decides
//! *which* files to write stays separate in each caller (`include_dir::Dir`
//! recursion vs. a flat `read_dir` are different enough types that forcing
//! them through one walker isn't worth it).

use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Command, Stdio};

pub(crate) const TSX_EXPORT_PREFIX: &str = "__autoreview_tsx__";

/// Writes only the ast-grep portion of an Autoreview pattern rule. Recent
/// ast-grep versions reject unknown top-level fields.
pub(crate) fn write_rule_file(dest_path: &Path, contents: &str) -> anyhow::Result<()> {
    write_scoped_rule_file(dest_path, contents, &[])
}

pub(crate) fn write_scoped_rule_file(
    dest_path: &Path,
    contents: &str,
    excluded_paths: &[String],
) -> anyhow::Result<()> {
    let mut rule: serde_yaml::Mapping = serde_yaml::from_str(contents)?;
    let language = serde_yaml::Value::String("language".to_owned());
    let typescript_only = rule
        .remove("typescriptOnly")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    for key in ["category", "semantic", "kind"] {
        rule.remove(serde_yaml::Value::String(key.to_string()));
    }
    if !excluded_paths.is_empty() {
        let ignored = rule.entry("ignores".into())
            .or_insert_with(|| serde_yaml::Value::Sequence(Vec::new()));
        let globs = ignored.as_sequence_mut()
            .ok_or_else(|| anyhow::anyhow!("rule ignores must be a sequence"))?;
        globs.extend(excluded_paths.iter().map(|path| {
            serde_yaml::Value::String(globset::escape(path))
        }));
    }
    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut yaml = serde_yaml::to_string(&rule)?;
    if !typescript_only
        && rule.get(&language).and_then(serde_yaml::Value::as_str) == Some("TypeScript")
    {
        let id = rule
            .get("id")
            .and_then(serde_yaml::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("TypeScript pattern rule requires an id"))?;
        let variant_id = serde_yaml::Value::String(format!("{TSX_EXPORT_PREFIX}{id}"));
        rule.insert("id".into(), variant_id);
        rule.insert(language, serde_yaml::Value::String("Tsx".to_owned()));
        yaml.push_str("---\n");
        yaml.push_str(&serde_yaml::to_string(&rule)?);
    }
    std::fs::write(dest_path, yaml)?;
    Ok(())
}

/// Writes `sgconfig.yml` pointing at `temp_dir/rules` (which the caller must
/// have already populated) and invokes `ast-grep scan --json` against
/// `relevant`. Returns `Ok(None)` when the `ast-grep` binary isn't on
/// PATH — the caller's graceful-degradation signal, matching both
/// `run_ast_grep` and `run_shadow_rules`'s existing contract of returning
/// an empty finding list (not an error) in that case.
pub(crate) fn run_ast_grep_scan(
    temp_dir: &Path,
    repo_root: &Path,
    relevant: &[&str],
) -> anyhow::Result<Option<Vec<serde_json::Value>>> {
    scan_in_batches(temp_dir, relevant, |config, batch, _| scan_batch(config, repo_root, batch))
}

/// The same, but it stops as soon as there are `max` matches, or when they
/// take too much memory. Then the second value is true.
pub(crate) fn run_ast_grep_scan_up_to(
    max: usize,
    temp_dir: &Path,
    repo_root: &Path,
    relevant: &[&str],
) -> anyhow::Result<Option<(Vec<serde_json::Value>, bool)>> {
    let mut is_cut = false;
    let matches = scan_in_batches(temp_dir, relevant, |config, batch, found| {
        if is_cut {
            return Ok(Some(Vec::new()));
        }
        let scanned = scan_batch_up_to(max.saturating_sub(found), config, repo_root, batch)?;
        Ok(scanned.map(|(matches, was_cut)| {
            is_cut = was_cut;
            matches
        }))
    })?;
    Ok(matches.map(|matches| (matches, is_cut)))
}

/// `scan` also gets how many matches there are so far.
fn scan_in_batches(
    temp_dir: &Path,
    relevant: &[&str],
    mut scan: impl FnMut(&Path, &[&str], usize) -> anyhow::Result<Option<Vec<serde_json::Value>>>,
) -> anyhow::Result<Option<Vec<serde_json::Value>>> {
    // sgconfig.yml must live outside `rules/` — ruleDirs scans every YAML
    // file in that directory recursively, so a config file placed inside it
    // gets misinterpreted as a rule file too.
    let sgconfig_path = temp_dir.join("sgconfig.yml");
    std::fs::write(&sgconfig_path, "ruleDirs:\n  - rules\n")?;

    // Keep the combined argument size below Windows' process limit.
    // Bound both path count and length to cover quoting and command flags.
    const PATH_BUDGET: usize = 12_000;
    let mut matches = Vec::new();
    let mut batch = Vec::new();
    let mut size = 0;
    for path in relevant {
        let path_size = path.len() + 3;
        if size + path_size > PATH_BUDGET && !batch.is_empty() {
            let Some(found) = scan(&sgconfig_path, &batch, matches.len())? else {
                return Ok(None);
            };
            matches.extend(found);
            batch.clear();
            size = 0;
        }
        batch.push(*path);
        size += path_size;
    }
    if !batch.is_empty() {
        let Some(found) = scan(&sgconfig_path, &batch, matches.len())? else {
            return Ok(None);
        };
        matches.extend(found);
    }
    Ok(Some(matches))
}

fn scan_batch(
    sgconfig_path: &Path,
    repo_root: &Path,
    relevant: &[&str],
) -> anyhow::Result<Option<Vec<serde_json::Value>>> {
    let output = match Command::new("ast-grep")
        .arg("scan")
        .arg("--config")
        .arg(sgconfig_path)
        .arg("--json")
        .arg("--")
        .args(relevant)
        .current_dir(repo_root)
        .output()
    {
        Ok(output) => output,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };

    // ast-grep exits non-zero when error-severity rules match — that's
    // signal, not failure. Only a genuinely unparsable stdout means the
    // tool itself broke (bad rule file, crash, etc).
    let stdout = String::from_utf8_lossy(&output.stdout);
    match serde_json::from_str::<Vec<serde_json::Value>>(&stdout) {
        Ok(mut matches) => {
            restore_pattern_rule_ids(&mut matches);
            Ok(Some(matches))
        }
        Err(err) => anyhow::bail!(
            "ast-grep produced unparsable output: {err}. stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        ),
    }
}

fn scan_batch_up_to(
    max: usize,
    sgconfig_path: &Path,
    repo_root: &Path,
    relevant: &[&str],
) -> anyhow::Result<Option<(Vec<serde_json::Value>, bool)>> {
    // Every match comes with its lines, which can be long.
    const MAX_BYTES: u64 = 64 << 20;
    let messages = sgconfig_path.with_file_name("messages.txt");
    let started = Command::new("ast-grep")
        .arg("scan")
        .arg("--config")
        .arg(sgconfig_path)
        .arg("--json=stream")
        .arg("--")
        .args(relevant)
        .current_dir(repo_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(std::fs::File::create(&messages)?)
        .spawn();
    let mut child = match started {
        Ok(child) => child,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let mut output = BufReader::new(child.stdout.take().ok_or_else(|| anyhow::anyhow!("ast-grep has no output"))?.take(MAX_BYTES));
    let mut matches = Vec::new();
    let mut line = Vec::new();
    let read = loop {
        line.clear();
        match output.read_until(b'\n', &mut line) {
            Ok(0) => break Ok(output.get_ref().limit() == 0),
            Ok(_) if matches.len() == max || output.get_ref().limit() == 0 => break Ok(true),
            Ok(_) => match serde_json::from_slice(&line) {
                Ok(hit) => matches.push(hit),
                Err(err) => break Err(anyhow::anyhow!("ast-grep produced unparsable output: {err}")),
            },
            Err(err) => break Err(err.into()),
        }
    };
    if !matches!(read, Ok(false)) {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let is_cut = read?;
    // It also fails when a rule with the severity error matches.
    anyhow::ensure!(
        is_cut || status.success() || !matches.is_empty(),
        "ast-grep failed: {}",
        String::from_utf8_lossy(&std::fs::read(&messages)?).trim()
    );
    restore_pattern_rule_ids(&mut matches);
    Ok(Some((matches, is_cut)))
}

fn restore_pattern_rule_ids(matches: &mut [serde_json::Value]) {
    for hit in matches {
        if hit.get("language").and_then(serde_json::Value::as_str) != Some("Tsx") {
            continue;
        }
        if let Some(id) = hit
            .get("ruleId")
            .and_then(serde_json::Value::as_str)
            .and_then(|id| id.strip_prefix(TSX_EXPORT_PREFIX))
        {
            hit["ruleId"] = serde_json::Value::String(id.to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scan_stops_at_the_limit() {
        if !Command::new("ast-grep").arg("--version").output().is_ok_and(|output| output.status.success()) {
            return;
        }
        let repo = autoreview_test_support::init_repo(&[("a.js", "run(1);\nrun(2);\n"), ("b.js", "run(3);\n"), ("c.js", "stop();\n")]);
        let config = tempfile::tempdir().unwrap();
        let rule = |text: &str| {
            std::fs::create_dir_all(config.path().join("rules")).unwrap();
            std::fs::write(config.path().join("rules/rule.yml"), text).unwrap();
        };
        let scan = |max: usize, paths: &[&str]| run_ast_grep_scan_up_to(max, config.path(), repo.path(), paths);
        rule("id: r\nlanguage: JavaScript\nseverity: error\nmessage: m\nrule: {pattern: run($A)}\n");
        for (max, paths, expected) in [
            (2, &["a.js", "b.js"][..], (2, true)),
            (3, &["a.js", "b.js"], (3, false)),
            (0, &["a.js"], (0, true)),
            (0, &["c.js"], (0, false)),
        ] {
            let (matches, is_cut) = scan(max, paths).unwrap().unwrap();
            assert_eq!((matches.len(), is_cut), expected, "{max} {paths:?}");
        }
        // Several calls of ast-grep, as the paths are too long for one.
        let many = vec!["a.js"; 4000];
        let (matches, is_cut) = scan(3000, &many).unwrap().unwrap();
        assert_eq!((matches.len(), is_cut), (3000, true));
        rule("id: r\nlanguage: JavaScript\n");
        assert!(scan(9, &["a.js"]).unwrap_err().to_string().starts_with("ast-grep failed: "));
    }
}
