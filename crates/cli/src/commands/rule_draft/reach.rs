//! Where else in the repository a drafted rule reports something. That shows
//! more bugs of the same kind, or that the rule is too broad or too narrow.

use std::path::Path;
use std::process::Command;

use anyhow::ensure;
use autoreview_core::execution::workspace::elsewhere;
use autoreview_core::find_pattern_rule_lines;
use autoreview_langsupport::{language_for_path, Language};
use autoreview_schema::{Location, LocationRange};

use super::{overlaps, Draft};

const SHOWN: usize = 5;

/// Never an error: the draft is good without this.
pub(super) fn describe(draft: &Draft, language: Language, reported: &Location, checkout: &Path) -> String {
    if draft.kind != "pattern" {
        return format!("Not checked how often a {} rule reports something in the rest of the repository.", draft.kind);
    }
    match other_places(draft, language, reported, checkout) {
        Ok(places) if places.is_empty() => "It matches nothing else in this repository. Check that it isn't too specific.".into(),
        Ok(places) => {
            let mut shown: Vec<_> = places.iter().take(SHOWN).map(|(path, line)| format!("  {path}:{line}")).collect();
            if places.len() > SHOWN {
                shown.push(format!("  and {} more", places.len() - SHOWN));
            }
            format!("It also matches {} other place(s) in this repository. They have the same problem, or the rule is too broad:\n{}", places.len(), shown.join("\n"))
        }
        Err(err) => format!("Not checked how often it reports something in the rest of the repository: {err:#}"),
    }
}

pub(super) fn other_places(draft: &Draft, language: Language, reported: &Location, checkout: &Path) -> anyhow::Result<Vec<(String, u32)>> {
    let listed = elsewhere(Command::new("git")).current_dir(checkout).args(["ls-files", "-z"]).output()?;
    ensure!(listed.status.success(), "git ls-files failed: {}", String::from_utf8_lossy(&listed.stderr).trim());
    let paths: Vec<String> = String::from_utf8_lossy(&listed.stdout)
        .split_terminator('\0')
        .filter(|path| language_for_path(Path::new(path)).is_some_and(|found| found.matches_rule_language(language)))
        .map(str::to_owned)
        .collect();
    let mut places: Vec<_> = find_pattern_rule_lines(checkout, &paths, &draft.yaml)?
        .ok_or_else(|| anyhow::anyhow!("ast-grep is not installed"))?
        .into_iter()
        .filter(|(path, start, end)| {
            let range = LocationRange { start_line: *start, end_line: Some(*end), ..Default::default() };
            *path != reported.path || !overlaps(range, reported.range)
        })
        .map(|(path, start, _)| (path, start))
        .collect();
    places.sort();
    places.dedup();
    Ok(places)
}
