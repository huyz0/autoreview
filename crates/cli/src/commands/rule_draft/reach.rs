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
/// Nobody reads more, and a rule can match every word of a large repository.
const MAX_MATCHES: usize = 1000;

pub(super) struct OtherPlaces {
    /// Path and line.
    pub(super) places: Vec<(String, u32)>,
    /// Whether there are more than these.
    pub(super) has_more: bool,
}

impl OtherPlaces {
    pub(super) fn are_more_than(&self, max: usize) -> bool {
        self.has_more || self.places.len() > max
    }

    pub(super) fn count(&self) -> String {
        format!("{}{}", if self.has_more { "at least " } else { "" }, self.places.len())
    }
}

/// Never an error: the draft is good without this.
pub(super) fn describe(draft: &Draft, language: Language, reported: &Location, checkout: &Path) -> String {
    if draft.kind != "pattern" {
        return format!("Not checked how often a {} rule reports something in the rest of the repository.", draft.kind);
    }
    match other_places(draft, language, reported, checkout) {
        Ok(found) if !found.are_more_than(0) => "It matches nothing else in this repository. Check that it isn't too specific.".into(),
        Ok(found) => {
            let places = &found.places;
            let mut shown: Vec<_> = places.iter().take(SHOWN).map(|(path, line)| format!("  {path}:{line}")).collect();
            if places.len() > SHOWN {
                shown.push(format!("  and {} more", places.len() - SHOWN));
            }
            format!("It also matches {} other place(s) in this repository. They have the same problem, or the rule is too broad:\n{}", found.count(), shown.join("\n"))
        }
        Err(err) => format!("Not checked how often it reports something in the rest of the repository: {err:#}"),
    }
}

pub(super) fn other_places(draft: &Draft, language: Language, reported: &Location, checkout: &Path) -> anyhow::Result<OtherPlaces> {
    let listed = elsewhere(Command::new("git")).current_dir(checkout).args(["ls-files", "-z"]).output()?;
    ensure!(listed.status.success(), "git ls-files failed: {}", String::from_utf8_lossy(&listed.stderr).trim());
    let paths: Vec<String> = String::from_utf8_lossy(&listed.stdout)
        .split_terminator('\0')
        .filter(|path| language_for_path(Path::new(path)).is_some_and(|found| found.matches_rule_language(language)))
        .map(str::to_owned)
        .collect();
    let (found, has_more) = find_pattern_rule_lines(checkout, &paths, &draft.yaml, MAX_MATCHES)?
        .ok_or_else(|| anyhow::anyhow!("ast-grep is not installed"))?;
    let mut places: Vec<_> = found
        .into_iter()
        .filter(|(path, start, end)| {
            let range = LocationRange { start_line: *start, end_line: Some(*end), ..Default::default() };
            *path != reported.path || !overlaps(range, reported.range)
        })
        .map(|(path, start, _)| (path, start))
        .collect();
    places.sort();
    places.dedup();
    Ok(OtherPlaces { places, has_more })
}
