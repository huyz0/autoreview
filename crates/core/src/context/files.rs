//! Reads files of the reviewed repository, which is not trusted.

use std::cell::OnceCell;
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::triage::signals::DiffFacts;

use super::instructions::is_instruction_file;

const MAX_FILE_BYTES: u64 = 64 * 1024;
/// How many links written as files are followed in a row.
const MAX_LINKS: usize = 4;

/// Reads the start of a file whose real place is inside the repository, and
/// returns that place too. The reviewed code is not trusted: a link in it
/// must not bring a file of this computer into a prompt.
pub(super) fn read_inside(canonical_repo_root: &Path, path: &Path) -> Option<(String, String)> {
    let canonical = path.canonicalize().ok()?;
    let relative = canonical.strip_prefix(canonical_repo_root).ok()?;
    if relative.components().any(|part| part.as_os_str() == ".git") || !canonical.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    File::open(&canonical).ok()?.take(MAX_FILE_BYTES).read_to_end(&mut bytes).ok()?;
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        // The limit can fall inside a character.
        Err(error) if error.as_bytes().len() as u64 == MAX_FILE_BYTES && error.utf8_error().error_len().is_none() => {
            let end = error.utf8_error().valid_up_to();
            String::from_utf8(error.into_bytes()[..end].to_vec()).ok()?
        }
        Err(_) => return None,
    };
    Some((relative.to_str()?.replace('\\', "/"), text))
}

/// A small, dependency-free recursive file walk, in the order of the names —
/// this module only needs to glob-match a handful of doc-shaped directories,
/// not general-purpose gitignore-aware traversal (that's the analyzers'
/// concern, via the tools they shell out to). A linked directory is followed
/// once, and only inside the repository.
pub(super) fn walk_files(dir: &Path, canonical_repo_root: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, root: &Path, linked: &mut HashSet<PathBuf>, results: &mut Vec<PathBuf>) {
        const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "dist", "vendor"];
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut paths = entries.flatten().map(|entry| entry.path()).collect::<Vec<_>>();
        paths.sort();
        for path in paths {
            if !path.is_dir() {
                results.push(path);
                continue;
            }
            if path.file_name().and_then(|name| name.to_str()).is_some_and(|name| SKIP_DIRS.contains(&name)) {
                continue;
            }
            if path.is_symlink() {
                let inside = path.canonicalize().ok().filter(|target| target.starts_with(root));
                if !inside.is_some_and(|target| linked.insert(target)) {
                    continue;
                }
            }
            walk(&path, root, linked, results);
        }
    }

    let mut results = Vec::new();
    if let Some(start) = dir.canonicalize().ok().filter(|dir| dir.starts_with(canonical_repo_root)) {
        walk(dir, canonical_repo_root, &mut HashSet::from([start]), &mut results);
    }
    results
}

/// Reads instruction files as they were before the change. Otherwise a pull
/// request could write the rules it is reviewed by.
pub(super) struct Reader<'a> {
    pub(super) repo_root: &'a Path,
    pub(super) canonical_root: &'a Path,
    pub(super) facts: &'a DiffFacts,
    pub(super) changed: HashSet<&'a str>,
    /// The commit that the change started from.
    pub(super) base: OnceCell<Option<String>>,
}

impl Reader<'_> {
    /// The file's real path in the repository, and its text. A text that is
    /// only the path of a document is a link that Git wrote as a file, as it
    /// does on Windows. It is followed like any other link.
    pub(super) fn read(&self, path: &str) -> Option<(String, String)> {
        let (mut real, mut text) = self.read_file(path)?;
        for _ in 0..MAX_LINKS {
            let target = text.trim();
            if target.contains(char::is_whitespace) || !is_text_document(target) {
                break;
            }
            let Some(next) = resolve(folder_of(&real), target).and_then(|target| self.read_file(&target)) else {
                break;
            };
            (real, text) = next;
        }
        Some((real, text))
    }

    fn read_file(&self, path: &str) -> Option<(String, String)> {
        // The change may have turned a folder into a link to another one.
        let mut parent = path;
        while let Some((folder, _)) = parent.rsplit_once('/') {
            if self.changed.contains(folder) {
                return None;
            }
            parent = folder;
        }
        if self.changed.contains(path) {
            return Some((path.to_string(), self.before(path)?));
        }
        let (real, text) = read_inside(self.canonical_root, &self.repo_root.join(path))?;
        // A link must not turn another kind of file, such as `.env`, into
        // instructions.
        if real != path && !is_text_document(&real) && !is_instruction_file(&real) {
            return None;
        }
        if self.changed.contains(real.as_str()) {
            let text = self.before(&real)?;
            return Some((real, text));
        }
        Some((real, text))
    }

    fn before(&self, path: &str) -> Option<String> {
        let base = self
            .base
            .get_or_init(|| {
                self.git(&["merge-base", &self.facts.base_ref, &self.facts.head_ref])
                    .map(|commit| commit.trim().to_string())
            })
            .as_ref()?;
        let show = |path: &str| self.git(&["show", &format!("{base}:{path}")]);
        show(path).or_else(|| {
            // A project that renames `CLAUDE.md` to `AGENTS.md` keeps its rules.
            let renamed = self.facts.files.iter().find(|file| file.path == path)?;
            show(renamed.old_path.as_deref().filter(|old| is_instruction_file(old))?)
        })
    }

    fn git(&self, args: &[&str]) -> Option<String> {
        let output = Command::new("git").args(args).current_dir(self.repo_root).output().ok()?;
        output.status.success().then(|| String::from_utf8(output.stdout).ok()).flatten()
    }
}

pub(super) fn folder_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

pub(super) fn is_text_document(path: &str) -> bool {
    [".md", ".mdc", ".txt"].iter().any(|ending| path.ends_with(ending))
}

/// `target` seen from `folder`, as a path from the top folder. `None` when
/// it leaves the repository.
pub(super) fn resolve(folder: &str, target: &str) -> Option<String> {
    let mut parts = folder.split('/').filter(|part| !part.is_empty()).collect::<Vec<_>>();
    for part in Path::new(target).components() {
        match part {
            Component::Normal(part) => parts.push(part.to_str()?),
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(parts.join("/"))
}
