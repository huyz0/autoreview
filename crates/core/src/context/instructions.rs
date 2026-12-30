//! The instruction files that teams write for coding agents.
//!
//! Each agent has its own file names, and its own front matter to say which
//! files a rule is for. The tables below follow the agents' documentation as
//! of December 2026. A new agent is a new row.

use std::collections::BTreeSet;
use std::path::Path;

use globset::GlobSet;

use crate::triage::signals::DiffFacts;

use super::base::{folder_of, is_text_document, resolve, Base};
use super::doc::{Doc, Rank};
use super::listed;
use super::repeats::title_words;
use super::scope::{compile_patterns, front_matter, Applies, When};

/// Files read in the top folder and in each folder above a changed file. Only
/// the first file of a row that has text counts.
const FOLDER_FILES: &[&[&str]] = &[
    &["REVIEW.md"],
    &["AGENTS.override.md", "AGENTS.md", "AGENT.md"],
    &[".claude/AGENTS.md"],
    &["CLAUDE.md"],
    &[".claude/CLAUDE.md"],
    &["GEMINI.md"],
];

/// Files that agents read in the top folder only.
const TOP_FILES: &[&str] = &[
    ".github/copilot-instructions.md",
    ".junie/AGENTS.md",
    ".junie/guidelines.md",
    ".cursorrules",
    ".windsurfrules",
    ".devin/global_rules.md",
    ".windsurf/global_rules.md",
    ".clinerules",
    ".roorules",
    ".rules",
];

/// Personal files. They are not project conventions, so a review leaves them
/// out, but they are instruction files all the same.
const PERSONAL_FILES: &[&str] = &["CLAUDE.local.md", "AGENTS.local.md"];

struct RuleFolder {
    path: &'static str,
    endings: &'static [&'static str],
    when: When,
    /// Also read in the folders above a changed file.
    nested: bool,
}

const fn folder(path: &'static str, endings: &'static [&'static str], when: When) -> RuleFolder {
    RuleFolder { path, endings, when, nested: false }
}

const RULE_FOLDERS: &[RuleFolder] = &[
    RuleFolder { nested: true, ..folder(".claude/rules", &[".md"], When::Paths) },
    RuleFolder { nested: true, ..folder(".cursor/rules", &[".mdc"], When::Cursor) },
    folder(COPILOT_FOLDER, &[".instructions.md"], When::Copilot),
    folder(".agents/rules", &[".md"], When::Trigger),
    folder(".agent/rules", &[".md"], When::Trigger),
    RuleFolder { nested: true, ..folder(".devin/rules", &[".md"], When::Trigger) },
    RuleFolder { nested: true, ..folder(".windsurf/rules", &[".md"], When::Trigger) },
    folder(".clinerules", &[".md", ".txt"], When::Cline),
    folder(".cline/rules", &[".md", ".txt"], When::Cline),
    folder(".kiro/steering", &[".md"], When::Kiro),
    folder(".roo/rules", &[".md", ".txt"], When::Always),
    folder(".junie/rules", &[".md"], When::Always),
    folder(".junie/guidelines", &[".md"], When::Always),
];

const COPILOT_FOLDER: &str = ".github/instructions";

/// More files than this in one rule folder are not read.
const MAX_RULE_FILES: usize = 200;
/// How far `@file` imports are followed, as in Claude Code.
const MAX_IMPORT_DEPTH: usize = 4;
/// How many files the documents of one folder can import.
const MAX_IMPORTS: usize = 40;

/// Whether `path` is an instruction file of a coding agent. This knows more
/// files than a review reads: personal ones, and rule folders at any depth.
pub(crate) fn is_instruction_file(path: &str) -> bool {
    let parts = path.split(['/', '\\']).collect::<Vec<_>>();
    if parts.iter().any(|part| matches!(*part, "" | "." | "..")) {
        return false;
    }
    let path = parts.join("/");
    let ends_with_file = |file: &str| {
        path.strip_suffix(file).is_some_and(|before| before.is_empty() || before.ends_with('/'))
    };
    TOP_FILES.contains(&path.as_str())
        || PERSONAL_FILES.iter().any(|file| ends_with_file(file))
        || FOLDER_FILES.iter().flat_map(|row| row.iter()).any(|file| ends_with_file(file))
        || RULE_FOLDERS.iter().any(|folder| {
            let inside = format!("{}/", folder.path);
            let below = path.starts_with(&inside)
                || folder.path != COPILOT_FOLDER && path.contains(&format!("/{inside}"));
            below && folder.endings.iter().any(|ending| path.ends_with(ending))
        })
}

/// The instruction files that apply to the change, as they were before it:
/// those for a part of the code first, the closest to it at the front, then
/// the general ones.
pub(super) fn collect(repo_root: &Path, facts: &DiffFacts) -> Vec<Doc> {
    let Some(base) = Base::open(repo_root, facts) else {
        return Vec::new();
    };
    let mut collector = Collector { base, facts, seen: Vec::new(), imports: 0, docs: Vec::new() };
    // The top folder goes first: what it gives applies everywhere, so a
    // subfolder that imports the same file adds nothing.
    collector.folder("");
    for folder in folders_above(facts) {
        collector.folder(&folder);
    }
    let mut docs = collector.docs.split_off(0);
    docs.sort_by_key(|doc| {
        let closeness = if doc.scoped { (doc.depth, doc.covers.len()) } else { (0, 0) };
        (!doc.scoped, std::cmp::Reverse(closeness))
    });
    docs
}

/// Every folder below the top one that holds a changed file, at any depth.
fn folders_above(facts: &DiffFacts) -> BTreeSet<String> {
    let mut folders = BTreeSet::new();
    for path in facts.files.iter().map(|file| file.path.as_str()) {
        let mut path = path;
        while let Some((folder, _)) = path.rsplit_once('/') {
            if !folders.insert(folder.to_string()) {
                break;
            }
            path = folder;
        }
    }
    folders
}

fn join(folder: &str, path: &str) -> String {
    if folder.is_empty() { path.to_string() } else { format!("{folder}/{path}") }
}

struct Collector<'a> {
    base: Base,
    facts: &'a DiffFacts,
    seen: Vec<Seen>,
    /// How many files the current folder imported.
    imports: usize,
    docs: Vec<Doc>,
}

/// A file that was read already.
struct Seen {
    path: String,
    covers: Vec<usize>,
    rank: Rank,
}

/// Where a document was found, and when it applies.
#[derive(Clone)]
struct Place<'a> {
    folder: &'a str,
    covers: Vec<usize>,
    scoped: bool,
    rank: Rank,
    /// What the label says about when the document applies.
    notes: Vec<String>,
    imported_by: Option<String>,
    /// How many imports lead here.
    imports: usize,
}

type Queue<'a> = Vec<(String, Place<'a>)>;

impl Collector<'_> {
    fn folder(&mut self, folder: &str) {
        let covers = self.matching(folder, None);
        let scoped = !folder.is_empty();
        let notes = if scoped { vec![format!("for files under {folder}/")] } else { Vec::new() };
        let main = Place { folder, covers, scoped, rank: Rank::Main, notes, imported_by: None, imports: 0 };
        let other = Place { rank: Rank::Other, ..main.clone() };
        let mut queue = Vec::new();
        self.imports = 0;
        for row in FOLDER_FILES {
            let place = if row.contains(&"GEMINI.md") { &other } else { &main };
            for file in *row {
                if self.document(&join(folder, file), When::Paths, place, &mut queue) {
                    break;
                }
            }
        }
        if folder.is_empty() {
            for file in TOP_FILES {
                self.document(file, When::Paths, &other, &mut queue);
            }
        }
        for rules in RULE_FOLDERS.iter().filter(|rules| rules.nested || folder.is_empty()) {
            let has_ending = |path: &str| rules.endings.iter().any(|ending| path.ends_with(ending));
            for path in self.base.below(&join(folder, rules.path), MAX_RULE_FILES, has_ending) {
                self.document(&path, rules.when, &other, &mut queue);
            }
        }
        let mut next = 0;
        while let Some((path, place)) = queue.get(next).cloned() {
            self.document(&path, When::Paths, &place, &mut queue);
            next += 1;
        }
    }

    /// The changed files below `folder` that match. Agents differ in whether
    /// patterns start at the folder that holds the rules or at the top one,
    /// so both count.
    fn matching(&self, folder: &str, patterns: Option<&GlobSet>) -> Vec<usize> {
        let files = self.facts.files.iter().map(|file| file.path.as_str()).enumerate();
        files
            .filter(|(_, path)| {
                let inside = if folder.is_empty() {
                    Some(*path)
                } else {
                    path.strip_prefix(folder).and_then(|rest| rest.strip_prefix('/'))
                };
                inside.is_some_and(|inside| patterns.is_none_or(|patterns| patterns.is_match(inside) || patterns.is_match(path)))
            })
            .map(|(index, _)| index)
            .collect()
    }

    /// Notes that a file is read. Returns false if it was already, for at
    /// least the same changed files. A copy that applies only if its
    /// description fits does not stand for one that always applies.
    fn is_new(&mut self, path: &str, place: &Place<'_>) -> bool {
        let is_known = self.seen.iter().any(|seen| {
            seen.path == path
                && (seen.rank != Rank::Last || place.rank == Rank::Last)
                && place.covers.iter().all(|file| seen.covers.contains(file))
        });
        if !is_known {
            self.seen.push(Seen { path: path.to_string(), covers: place.covers.clone(), rank: place.rank });
        }
        !is_known
    }

    /// Adds a document if it applies. Returns whether it has text. Files it
    /// imports go to `queue`, unless they are all it has: then they take its
    /// place.
    fn document<'p>(&mut self, path: &str, when: When, place: &Place<'p>, queue: &mut Queue<'p>) -> bool {
        let Some((real, text)) = self.base.read(path).filter(|(_, text)| !text.trim_matches(is_blank).is_empty()) else {
            return false;
        };
        let (applies, body) = front_matter(when, text.trim_start_matches('\u{feff}'));
        let Some(place) = self.narrowed(place, applies) else {
            return true;
        };
        if body.trim().is_empty() || !self.is_new(&real, &place) {
            return true;
        }
        let (targets, only_imports) = self.imports(&real, &body);
        let targets = targets.into_iter().filter(|_| place.imports < MAX_IMPORT_DEPTH).map(|target| {
            let imported_by = Some(path.to_string());
            let rank = if only_imports { place.rank } else { place.rank.max(Rank::Other) };
            (target, Place { imported_by, imports: place.imports + 1, rank, ..place.clone() })
        });
        if only_imports {
            for (target, place) in targets.collect::<Vec<_>>() {
                self.document(&target, When::Paths, &place, queue);
            }
            return true;
        }
        queue.extend(targets);
        self.add(path, body, place);
        true
    }

    /// The place with what the front matter says about when a rule applies.
    /// `None` when it does not apply to the change.
    fn narrowed<'p>(&self, place: &Place<'p>, applies: Applies) -> Option<Place<'p>> {
        let mut place = place.clone();
        match applies {
            Applies::Always => {}
            Applies::Files(patterns) => {
                let matching = self.matching(place.folder, Some(&compile_patterns(&patterns)));
                place.covers.retain(|file| matching.contains(file));
                if place.covers.is_empty() {
                    return None;
                }
                place.notes.push(format!("for files matching {}", listed(&patterns)));
                place.scoped = true;
            }
            Applies::OnRequest(description) => {
                place.notes.push(format!("only if this fits the change: {}", listed(&[description])));
                place.scoped = false;
                place.rank = Rank::Last;
            }
            Applies::Never => return None,
        }
        Some(place)
    }

    fn add(&mut self, path: &str, body: String, place: Place<'_>) {
        let imported = place.imported_by.map(|importer| format!("imported by {importer}"));
        let notes = imported.into_iter().chain(place.notes).collect::<Vec<_>>();
        let label = if notes.is_empty() { path.to_string() } else { format!("{path} ({})", notes.join("; ")) };
        self.docs.push(Doc {
            label,
            body,
            covers: place.covers,
            scoped: place.scoped,
            rank: place.rank,
            before_change: true,
            depth: if place.folder.is_empty() { 0 } else { place.folder.split('/').count() },
            limit: super::MAX_ITEM_CHARS,
        });
    }

    /// The documents that `text` imports with `@path`, and whether it holds
    /// nothing else.
    fn imports(&mut self, path: &str, text: &str) -> (Vec<String>, bool) {
        let folder = folder_of(path);
        let mut found = Vec::new();
        let mut import = |target: &str, collector: &mut Self| {
            let Some(target) = resolve(folder, target).filter(|target| is_text_document(target)) else {
                return false;
            };
            if found.contains(&target) {
                return true;
            }
            if collector.imports >= MAX_IMPORTS || !collector.base.has(&target) {
                return false;
            }
            collector.imports += 1;
            found.push(target);
            true
        };
        let mut only_imports = true;
        for line in lines_outside_code(text) {
            let Some(line) = line else {
                only_imports = false;
                continue;
            };
            let mut rest_is_import = true;
            for word in without_code_spans(line).split_whitespace() {
                let target = word.strip_prefix('@').map(|word| word.trim_end_matches(['.', ',', ';', ':', ')']));
                let imported = target.is_some_and(|target| import(target, self));
                rest_is_import &= imported || word == "-" || word == "*";
            }
            only_imports &= rest_is_import || line.starts_with('#') && title_words(line).is_empty();
        }
        let only_imports = only_imports && !found.is_empty();
        (found, only_imports)
    }
}

fn is_blank(character: char) -> bool {
    character.is_whitespace() || character == '\u{feff}'
}

/// Each line of a Markdown text, or `None` for a line of a code block.
pub(super) fn lines_outside_code(text: &str) -> impl Iterator<Item = Option<&str>> {
    let mut fence: Option<(char, usize)> = None;
    text.lines().map(move |line| {
        let start = line.trim_start();
        let mark = start.chars().next().filter(|mark| matches!(mark, '`' | '~'));
        let length = mark.map_or(0, |mark| start.chars().take_while(|character| *character == mark).count());
        match fence {
            Some((open, least)) => {
                if mark == Some(open) && length >= least && start[length..].trim().is_empty() {
                    fence = None;
                }
                None
            }
            None if length >= 3 && !start[length..].contains('`') => {
                fence = mark.map(|mark| (mark, length));
                None
            }
            None => Some(line),
        }
    })
}

/// The line with the text between backticks replaced, so that a path there
/// is not taken for an import.
fn without_code_spans(line: &str) -> String {
    let parts = line.split('`').collect::<Vec<_>>();
    let mut text = String::new();
    for (index, part) in parts.iter().enumerate() {
        let is_code = index % 2 == 1 && index + 1 < parts.len();
        text.push_str(if is_code { "`code`" } else { part });
    }
    text
}
