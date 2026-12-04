use std::{collections::HashSet, io::ErrorKind, path::Path};

use anyhow::{Context, Result};
use autoreview_schema::{AgentFinding, LocationRange};

use super::artifact_policy::{read_snapshot_file, Rule};

pub const PATH: &str = ".semgrepignore";
pub(super) const RULE: Rule = Rule {
    id: "semgrep-ignore-exclusion-added",
    category: "security",
    subcategory: "analysis.scan-scope",
    tool: "autoreview-semgrep-ignore",
    title: "A new exclusion pattern appears in the root .semgrepignore",
    reference: "https://semgrep.dev/docs/ignoring-files-folders-code/",
    enabled_by: "Changed tracked root .semgrepignore",
};

pub fn compare(base_root: &Path, head_root: &Path) -> Result<Vec<AgentFinding>> {
    let Some(current) = read_ignore(head_root)? else {
        return Ok(Vec::new());
    };
    let previous = read_ignore(base_root)?.unwrap_or_default();
    let mut known: HashSet<_> = previous.lines().filter_map(exclusion_pattern).collect();
    Ok(current
        .lines()
        .enumerate()
        .filter_map(|(line, source)| {
            let pattern = exclusion_pattern(source)?;
            if !known.insert(pattern) {
                return None;
            }
            let line = line as u32 + 1;
            Some(RULE.finding(
                PATH,
                LocationRange {
                    start_line: line,
                    end_line: Some(line),
                    start_col: None,
                    end_col: None,
                },
                "New direct Semgrep exclusion pattern",
                "Confirm that this additional exclusion is intended and that the omitted paths have appropriate review coverage.".into(),
            ))
        })
        .collect())
}

fn read_ignore(root: &Path) -> Result<Option<String>> {
    let root = root.canonicalize()?;
    match root.join(PATH).symlink_metadata() {
        Ok(meta) if meta.is_file() => read_snapshot_file(&root, Path::new(PATH))
            .with_context(|| format!("Could not read {PATH} as UTF-8"))
            .map(Some),
        Ok(_) => Ok(None),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("Could not inspect the root Semgrep ignore file"),
    }
}

fn exclusion_pattern(line: &str) -> Option<&str> {
    let trimmed = line.trim_end_matches(' ');
    if trimmed.trim().is_empty()
        || trimmed.starts_with(['#', '!', ':'])
        || trimmed.starts_with(char::is_whitespace)
        || trimmed.ends_with('\\') && trimmed.len() != line.len()
    {
        return None;
    }
    Some(trimmed)
}
