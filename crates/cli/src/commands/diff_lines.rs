use std::collections::HashMap;
use std::ops::RangeInclusive;
use std::path::Path;
use std::process::Command;

use autoreview_core::execution::workspace::elsewhere;
use autoreview_schema::{AgentFinding, Location, Side};

type Ranges = HashMap<String, Vec<RangeInclusive<u32>>>;

#[derive(Default)]
pub(super) struct ChangedLines {
    old: Ranges,
    new: Ranges,
    edits: HashMap<String, Vec<Edit>>,
}

#[derive(Clone, Copy)]
struct Edit {
    old: HunkRange,
    new: HunkRange,
}

#[derive(Clone, Copy)]
struct HunkRange {
    start: u32,
    count: u32,
}

impl ChangedLines {
    pub(super) fn load(repo: &Path, base: &str, head: &str) -> anyhow::Result<Self> {
        let output = Command::new("git")
            .args([
                "-c",
                "core.quotePath=false",
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--no-relative",
                "--find-renames",
            ])
            .args([
                "--src-prefix=a/",
                "--dst-prefix=b/",
                "--unified=0",
                &format!("{base}...{head}"),
                "--",
            ])
            .current_dir(repo)
            .output()?;
        anyhow::ensure!(
            output.status.success(),
            "could not read changed lines: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Self::parse(&output.stdout)
    }

    /// What was edited in the scratch checkout `root` since its commit.
    pub(super) fn uncommitted(root: &Path) -> anyhow::Result<Self> {
        let output = elsewhere(Command::new("git"))
            .args(["-c", "core.quotePath=false", "-c", "core.autocrlf=false", "diff", "--no-ext-diff", "--no-textconv"])
            .args(["--no-color", "--no-relative", "--no-renames", "--text", "--src-prefix=a/", "--dst-prefix=b/", "--unified=0", "HEAD", "--"])
            .current_dir(root)
            .output()?;
        anyhow::ensure!(output.status.success(), "could not read edited lines: {}", String::from_utf8_lossy(&output.stderr).trim());
        Self::parse(&output.stdout)
    }

    fn parse(patch: &[u8]) -> anyhow::Result<Self> {
        let mut ranges = Self::default();
        // Source lines can contain arbitrary bytes. Only headers need to
        // be decoded, and filenames are already checked by diff facts.
        let mut path: Option<String> = None;
        let mut old_path: Option<String> = None;
        let mut reading_headers = false;
        for line in patch.split(|byte| *byte == b'\n') {
            if line.starts_with(b"diff --git ") {
                path = None;
                old_path = None;
                reading_headers = true;
            } else if let Some(header) = line.strip_prefix(b"@@ -") {
                reading_headers = false;
                let header = std::str::from_utf8(header)?;
                let mut sides = header.split_ascii_whitespace();
                let old_range = sides
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("missing old-side range in Git diff"))?;
                let new_range = sides
                    .next()
                    .and_then(|range| range.strip_prefix('+'))
                    .ok_or_else(|| anyhow::anyhow!("invalid new-side range in Git diff"))?;
                let old = HunkRange::parse(old_range)?;
                let new = HunkRange::parse(new_range)?;
                insert_range(&mut ranges.old, old_path.as_ref(), old);
                insert_range(&mut ranges.new, path.as_ref(), new);
                if let Some(path) = &path {
                    ranges
                        .edits
                        .entry(path.clone())
                        .or_default()
                        .push(Edit { old, new });
                }
            } else if reading_headers {
                if let Some(new_path) = line.strip_prefix(b"+++ ") {
                    path = decode_path(new_path, b"b/")?;
                }
                if let Some(previous_path) = line.strip_prefix(b"--- ") {
                    old_path = decode_path(previous_path, b"a/")?;
                }
            }
        }
        Ok(ranges)
    }

    pub(super) fn contains_finding(&self, finding: &AgentFinding) -> bool {
        let primary_ranges = match finding.location.side {
            Side::New => &self.new,
            Side::Old => &self.old,
        };
        contains_location(primary_ranges, &finding.location)
            || finding.related_locations.iter().flatten().any(|location| {
                matches!(location.side, Side::New) && contains_location(&self.new, location)
            })
    }

    pub(super) fn contains_old_related(&self, finding: &AgentFinding) -> bool {
        finding.related_locations.iter().flatten().any(|location| {
            matches!(location.side, Side::Old) && contains_location(&self.old, location)
        })
    }

    /// Whether the head-side lines `start..=end` of `path` were added,
    /// changed, or had lines deleted between them.
    pub(super) fn touches_new(&self, path: &str, start: u32, end: u32) -> bool {
        self.new.get(path).is_some_and(|ranges| {
            ranges
                .iter()
                .any(|range| *range.start() <= end && *range.end() >= start)
        }) || self.edits.get(path).is_some_and(|edits| {
            edits
                .iter()
                .any(|edit| edit.new.count == 0 && start <= edit.new.start && edit.new.start < end)
        })
    }

    pub(super) fn first_changed_line(&self, path: &str, side: Side) -> Option<u32> {
        let ranges = match side {
            Side::New => &self.new,
            Side::Old => &self.old,
        };
        ranges.get(path)?.iter().map(|range| *range.start()).min()
    }

    /// Empty new ranges are positioned after the last line that precedes
    /// a deletion. Equal-width replacements can preserve an occurrence
    /// only when its normalized finding snippet also still matches.
    pub(super) fn baseline_line(&self, path: &str, line: u32) -> Option<u32> {
        let mut offset = 0;
        for edit in self.edits.get(path).into_iter().flatten() {
            let next = edit
                .new
                .start
                .saturating_add(u32::from(edit.new.count == 0));
            if line < next {
                break;
            }
            if line - next < edit.new.count {
                return (edit.old.count == edit.new.count)
                    .then(|| edit.old.start.saturating_add(line - next));
            }
            offset += i64::from(edit.old.count) - i64::from(edit.new.count);
        }
        u32::try_from(i64::from(line) + offset)
            .ok()
            .filter(|line| *line > 0)
    }
}

fn contains_location(ranges: &Ranges, location: &Location) -> bool {
    let start = location.range.start_line;
    let end = location.range.end_line.unwrap_or(start);
    ranges.get(&location.path).is_some_and(|ranges| {
        ranges
            .iter()
            .any(|range| *range.start() <= end && *range.end() >= start)
    })
}

impl HunkRange {
    fn parse(hunk: &str) -> anyhow::Result<Self> {
        let (start, count) = hunk.split_once(',').unwrap_or((hunk, "1"));
        Ok(Self {
            start: start.parse()?,
            count: count.parse()?,
        })
    }
}

fn insert_range(ranges: &mut Ranges, path: Option<&String>, hunk: HunkRange) {
    if let Some(path) = path.filter(|_| hunk.count > 0) {
        ranges
            .entry(path.clone())
            .or_default()
            .push(hunk.start..=hunk.start.saturating_add(hunk.count - 1));
    }
}

fn decode_path(path: &[u8], prefix: &[u8]) -> anyhow::Result<Option<String>> {
    if path == b"/dev/null" {
        return Ok(None);
    }
    let path = path.strip_suffix(b"\t").unwrap_or(path);
    let decoded = path
        .strip_prefix(b"\"")
        .and_then(|p| p.strip_suffix(b"\""))
        .map(decode_quoted_path)
        .transpose()?;
    let path = decoded.as_deref().unwrap_or(path);
    let path = path
        .strip_prefix(prefix)
        .ok_or_else(|| anyhow::anyhow!("invalid path in Git diff"))?;
    Ok(Some(std::str::from_utf8(path)?.to_owned()))
}

fn decode_quoted_path(path: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut bytes = path.iter().copied();
    let mut decoded = Vec::with_capacity(path.len());
    while let Some(byte) = bytes.next() {
        decoded.push(if byte == b'\\' {
            decode_escape(&mut bytes)?
        } else {
            byte
        });
    }
    Ok(decoded)
}

fn decode_escape(bytes: &mut impl Iterator<Item = u8>) -> anyhow::Result<u8> {
    const ESCAPES: &[(u8, u8)] = &[
        (b'\\', b'\\'),
        (b'"', b'"'),
        (b'a', 7),
        (b'b', 8),
        (b't', b'\t'),
        (b'n', b'\n'),
        (b'v', 11),
        (b'f', 12),
        (b'r', b'\r'),
    ];
    let value = bytes.next().and_then(|first| match first {
        b'0'..=b'3' => {
            let mut digit = || {
                bytes
                    .next()
                    .filter(|number| matches!(number, b'0'..=b'7'))
                    .map(|number| number - b'0')
            };
            Some((first - b'0') * 64 + digit()? * 8 + digit()?)
        }
        _ => ESCAPES
            .iter()
            .find_map(|&(escaped, decoded)| (escaped == first).then_some(decoded)),
    });
    value.ok_or_else(|| anyhow::anyhow!("invalid quoted Git path"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn touches_changed_and_deleted_head_lines() {
        let patch = b"diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n@@ -10,2 +10,3 @@\n@@ -40,2 +41,0 @@\n";
        let lines = ChangedLines::parse(patch).unwrap();
        assert!(lines.touches_new("a.rs", 1, 10));
        assert!(lines.touches_new("a.rs", 12, 20));
        assert!(!lines.touches_new("a.rs", 13, 40));
        assert!(lines.touches_new("a.rs", 35, 45), "lines were deleted after head line 41");
        assert!(!lines.touches_new("b.rs", 1, 100));
    }
}
