use std::fmt;
use std::path::{Path, PathBuf};

use autoreview_schema::{Location, LocationRange, Side};

use crate::analyzers::artifact_policy::{read_snapshot_file, snapshot_file_path};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Version(pub u16, pub u16, pub u16);

impl Version {
    fn parse(value: &str) -> Option<Self> {
        let mut parts = value.split('.');
        let major = number(parts.next()?)?;
        let minor = number(parts.next()?)?;
        let patch = parts.next().map(number).unwrap_or(Some(0))?;
        parts.next().is_none().then_some(Self(major, minor, patch))
    }
}

fn number(value: &str) -> Option<u16> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

impl fmt::Display for Version {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(output, "{}.{}.{}", self.0, self.1, self.2)
    }
}

pub(super) struct Requirements {
    path: PathBuf,
    text: String,
}

impl Requirements {
    pub(super) fn nearest(project: &Path, path: &str) -> Option<Self> {
        let root = project.canonicalize().ok()?;
        for folder in Path::new(path).ancestors().skip(1) {
            let path = folder.join("requirements.txt");
            if root.join(&path).symlink_metadata().is_err() {
                continue;
            }
            let resolved = snapshot_file_path(&root, &path)?;
            if resolved.metadata().ok()?.len() > 256 * 1024 {
                return None;
            }
            let text = read_snapshot_file(&root, &path)?;
            return Some(Self { path, text });
        }
        None
    }

    pub(super) fn exact(&self, package: &str) -> Option<(Version, Location)> {
        let mut found = None;
        for (index, raw) in self.text.lines().enumerate() {
            let line = raw.split_once('#').map_or(raw, |(suffix, _)| suffix).trim();
            if line.starts_with('-') || line.ends_with('\\') {
                return None;
            }
            let name_end = line
                .find(|ch: char| !ch.is_ascii_alphanumeric() && !matches!(ch, '-' | '_' | '.'))
                .unwrap_or(line.len());
            let (name, constraint) = line.split_at(name_end);
            if !name.eq_ignore_ascii_case(package) {
                continue;
            }
            if found.is_some() {
                return None;
            }
            let version = Version::parse(constraint.trim().strip_prefix("==")?.trim())?;
            let line = index as u32 + 1;
            let evidence = Location {
                path: self.path.to_string_lossy().replace('\\', "/"),
                range: LocationRange {
                    start_line: line,
                    end_line: Some(line),
                    ..Default::default()
                },
                snippet: format!("{package}=={version}"),
                side: Side::New,
            };
            found = Some((version, evidence));
        }
        found
    }
}
