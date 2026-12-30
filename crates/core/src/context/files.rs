//! Reads files of the reviewed checkout, which is not trusted.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

pub(super) const MAX_FILE_BYTES: u64 = 64 * 1024;
/// Linked directories followed in one walk. Links can lead to each other in
/// more ways than there is time for.
const MAX_LINKED_DIRS: usize = 100;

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
    Some((relative.to_str()?.replace('\\', "/"), start_of_text(bytes)?))
}

/// The text of a file of which at most `MAX_FILE_BYTES` were read. That limit
/// can fall inside a character.
pub(super) fn start_of_text(bytes: Vec<u8>) -> Option<String> {
    let is_cut = bytes.len() as u64 == MAX_FILE_BYTES;
    match String::from_utf8(bytes) {
        Ok(text) => Some(text),
        Err(error) if is_cut && error.utf8_error().error_len().is_none() => {
            let end = error.utf8_error().valid_up_to();
            String::from_utf8(error.into_bytes()[..end].to_vec()).ok()
        }
        Err(_) => None,
    }
}

/// A small, dependency-free recursive file walk, in the order of the names —
/// this module only needs to glob-match a handful of doc-shaped directories,
/// not general-purpose gitignore-aware traversal (that's the analyzers'
/// concern, via the tools they shell out to). A linked directory is followed
/// only inside the repository, and not into itself.
pub(super) fn walk_files(canonical_repo_root: &Path) -> Vec<PathBuf> {
    let mut walk = Walk { root: canonical_repo_root, inside: vec![canonical_repo_root.to_path_buf()], linked: 0, files: Vec::new() };
    walk.directory(canonical_repo_root);
    walk.files
}

struct Walk<'a> {
    root: &'a Path,
    /// The real places of the links that lead to the current directory.
    inside: Vec<PathBuf>,
    linked: usize,
    files: Vec<PathBuf>,
}

impl Walk<'_> {
    fn directory(&mut self, dir: &Path) {
        const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "dist", "vendor"];
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut paths = entries.flatten().map(|entry| entry.path()).collect::<Vec<_>>();
        paths.sort();
        for path in paths {
            if !path.is_dir() {
                self.files.push(path);
            } else if path.file_name().and_then(|name| name.to_str()).is_some_and(|name| SKIP_DIRS.contains(&name)) {
                continue;
            } else if path.is_symlink() {
                self.linked_directory(&path);
            } else {
                self.directory(&path);
            }
        }
    }

    fn linked_directory(&mut self, path: &Path) {
        let (Ok(target), Some(Ok(parent))) = (path.canonicalize(), path.parent().map(Path::canonicalize)) else {
            return;
        };
        let leads_back = parent.starts_with(&target) || self.inside.contains(&target);
        if leads_back || !target.starts_with(self.root) || self.linked == MAX_LINKED_DIRS {
            return;
        }
        self.linked += 1;
        self.inside.push(target);
        self.directory(path);
        self.inside.pop();
    }
}
