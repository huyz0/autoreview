//! Reads instruction files as they were before the change, from Git. The
//! checkout has them as the change left them, so a pull request could write the
//! rules it is reviewed by.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Component, Path};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use crate::triage::signals::DiffFacts;

use super::files::{start_of_text, MAX_FILE_BYTES};
use super::instructions::is_instruction_file;

/// How many links are followed for one path or folder.
const MAX_LINKS: usize = 40;

struct Entry {
    object: String,
    is_link: bool,
}

/// The documents in the commit that the change started from.
pub(super) struct Base {
    entries: BTreeMap<String, Entry>,
    objects: Objects,
}

impl Base {
    pub(super) fn open(repo_root: &Path, facts: &DiffFacts) -> Option<Self> {
        let commit = git(repo_root, &["merge-base", &facts.base_ref, &facts.head_ref])?;
        let listing = git(repo_root, &["ls-tree", "-r", "-z", "--full-tree", commit.trim()])?;
        let entries = listing.split('\0').filter_map(entry).collect();
        Some(Self { entries, objects: Objects::open(repo_root)? })
    }

    /// The real path of a document and its text. A link to another kind of
    /// file, such as `.env`, gives nothing.
    pub(super) fn read(&mut self, path: &str) -> Option<(String, String)> {
        let real = self.real_path(path)?;
        let object = self.entries.get(&real)?.object.clone();
        Some((real, self.objects.read(&object)?))
    }

    pub(super) fn has(&mut self, path: &str) -> bool {
        self.real_path(path).is_some_and(|real| self.entries.contains_key(&real))
    }

    /// The path without links in it. The file need not exist.
    fn real_path(&mut self, path: &str) -> Option<String> {
        let mut path = path.to_string();
        for _ in 0..MAX_LINKS {
            let ends = path.match_indices('/').map(|(end, _)| end).chain([path.len()]);
            let link = ends.map(|end| path.split_at(end)).find_map(|(start, rest)| {
                let entry = self.entries.get(start).filter(|entry| entry.is_link)?;
                Some((start.to_string(), rest.to_string(), entry.object.clone()))
            });
            let Some((link, rest, object)) = link else {
                return Some(path);
            };
            let target = resolve(folder_of(&link), &self.objects.read(&object)?)?;
            path = format!("{target}{rest}").trim_start_matches('/').to_string();
        }
        None
    }

    /// The documents below a folder, in the order of their names, by the path
    /// that leads there.
    pub(super) fn below(&mut self, folder: &str, most: usize, wanted: impl Fn(&str) -> bool) -> Vec<String> {
        let mut found = Vec::new();
        let mut links = 0;
        let mut folders = vec![(folder.to_string(), Vec::new())];
        while let Some((shown, mut above)) = folders.pop() {
            let Some(real) = self.real_path(&shown).filter(|real| !above.contains(real)) else {
                continue;
            };
            let start = if real.is_empty() { String::new() } else { format!("{real}/") };
            above.push(real);
            let inside = self.entries.range(start.clone()..).take_while(|(path, _)| path.starts_with(&start));
            let inside = inside.map(|(path, entry)| (path[start.len()..].to_string(), entry.is_link)).collect::<Vec<_>>();
            // Links to files that are not documents lead to nothing.
            links += usize::from(above.len() > 1 && !inside.is_empty());
            if links > MAX_LINKS {
                break;
            }
            for (rest, is_link) in inside {
                let path = format!("{shown}/{rest}");
                if !is_link || self.has(&path) {
                    found.extend(Some(path).filter(|path| wanted(path)));
                } else {
                    folders.push((path, above.clone()));
                }
            }
        }
        found.sort();
        found.truncate(most);
        found
    }
}

/// An entry of `git ls-tree`, if a review can need it.
fn entry(line: &str) -> Option<(String, Entry)> {
    let (about, path) = line.split_once('\t')?;
    let mut about = about.split(' ');
    let (mode, kind, object) = (about.next()?, about.next()?, about.next()?);
    let is_link = mode == "120000";
    let wanted = kind == "blob" && (is_link || is_text_document(path) || is_instruction_file(path));
    wanted.then(|| (path.to_string(), Entry { object: object.to_string(), is_link }))
}

fn git(repo_root: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).current_dir(repo_root).output().ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// One Git process that gives the content of any number of objects.
struct Objects {
    process: Child,
    requests: ChildStdin,
    answers: BufReader<ChildStdout>,
}

impl Objects {
    fn open(repo_root: &Path) -> Option<Self> {
        let mut process = Command::new("git")
            .args(["cat-file", "--batch"])
            .current_dir(repo_root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let requests = process.stdin.take()?;
        let answers = BufReader::new(process.stdout.take()?);
        Some(Self { process, requests, answers })
    }

    fn read(&mut self, object: &str) -> Option<String> {
        writeln!(self.requests, "{object}").ok()?;
        let mut header = String::new();
        self.answers.read_line(&mut header).ok()?;
        // `<object> blob <size>`, the content, and a line break.
        let size = header.trim().rsplit_once(" blob ")?.1.parse::<u64>().ok()?;
        let mut content = Vec::new();
        self.answers.by_ref().take(size.min(MAX_FILE_BYTES)).read_to_end(&mut content).ok()?;
        let rest = size - content.len() as u64 + 1;
        std::io::copy(&mut self.answers.by_ref().take(rest), &mut std::io::sink()).ok()?;
        start_of_text(content)
    }
}

impl Drop for Objects {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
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
