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
    /// What was read already, and for which changed files.
    seen: Vec<(String, Vec<usize>)>,
    imports: usize,
    docs: Vec<Doc>,
}

/// Where a document was found and how it is presented.
#[derive(Clone)]
struct Place<'a> {
    folder: &'a str,
    covers: Vec<usize>,
    imported_by: Option<String>,
    rank: Rank,
    /// How many imports lead here.
    imports: usize,
}

impl Collector<'_> {
    fn folder(&mut self, folder: &str) {
        let covers = self.covered(folder);
        let place = |rank| Place { folder, covers: covers.clone(), imported_by: None, rank, imports: 0 };
        let mut imports = Vec::new();
        for row in FOLDER_FILES {
            let rank = if row.contains(&"GEMINI.md") { Rank::Other } else { Rank::Main };
            for file in *row {
                if self.document(&join(folder, file), &place(rank), &mut imports) {
                    break;
                }
            }
        }
        if folder.is_empty() {
            for file in TOP_FILES {
                self.document(file, &place(Rank::Other), &mut imports);
            }
        }
        for rules in RULE_FOLDERS.iter().filter(|rules| rules.nested || folder.is_empty()) {
            self.rules(folder, rules);
        }
        let mut next = 0;
        while let Some((path, place)) = imports.get(next).cloned() {
            self.document(&path, &place, &mut imports);
            next += 1;
        }
    }

    fn covered(&self, folder: &str) -> Vec<usize> {
        self.matching(folder, None)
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

    fn is_new(&mut self, path: &str, covers: &[usize]) -> bool {
        let known = self
            .seen
            .iter()
            .any(|(seen, before)| seen == path && covers.iter().all(|file| before.contains(file)));
        if !known {
            self.seen.push((path.to_string(), covers.to_vec()));
        }
        !known
    }

    /// Adds a document without rules about when it applies. Returns whether
    /// it has text. Files it imports go to `imports`, unless they are all it
    /// has: then they take its place.
    fn document<'p>(&mut self, path: &str, place: &Place<'p>, imports: &mut Vec<(String, Place<'p>)>) -> bool {
        let Some((real, text)) = self.base.read(path) else {
            return false;
        };
        let text = text.trim_start_matches('\u{feff}');
        if text.trim().is_empty() {
            return false;
        }
        if !self.is_new(&real, &place.covers) {
            return true;
        }
        let (targets, only_imports) = self.imports(&real, text);
        let targets = targets.into_iter().filter(|_| place.imports < MAX_IMPORT_DEPTH).map(|target| {
            let imported_by = Some(path.to_string());
            let rank = if only_imports { place.rank } else { Rank::Other };
            (target, Place { imported_by, imports: place.imports + 1, rank, ..place.clone() })
        });
        if only_imports {
            for (target, place) in targets.collect::<Vec<_>>() {
                self.document(&target, &place, imports);
            }
            return true;
        }
        imports.extend(targets);

        let mut notes = Vec::new();
        if let Some(importer) = &place.imported_by {
            notes.push(format!("imported by {importer}"));
        }
        let (applies, body) = front_matter(When::Paths, text);
        let mut covers = place.covers.clone();
        let mut scoped = !place.folder.is_empty();
        if scoped {
            notes.push(format!("for files under {}/", place.folder));
        }
        if let Applies::Files(patterns) = applies {
            let matching = self.matching(place.folder, Some(&compile_patterns(&patterns)));
            if matching.is_empty() {
                return true;
            }
            notes.push(format!("for files matching {}", listed(&patterns)));
            (covers, scoped) = (matching, true);
        }
        self.push(path, &notes, body, Placement { covers, scoped, rank: place.rank, folder: place.folder });
        true
    }

    fn rules(&mut self, folder: &str, rules: &RuleFolder) {
        let has_ending = |path: &str| rules.endings.iter().any(|ending| path.ends_with(ending));
        for path in self.base.below(&join(folder, rules.path), MAX_RULE_FILES, has_ending) {
            self.rule(folder, rules, &path);
        }
    }

    fn rule(&mut self, folder: &str, rules: &RuleFolder, path: &str) {
        let Some((real, text)) = self.base.read(path) else {
            return;
        };
        let (applies, body) = front_matter(rules.when, text.trim_start_matches('\u{feff}'));
        let mut notes = Vec::new();
        if !folder.is_empty() {
            notes.push(format!("for files under {folder}/"));
        }
        let mut rank = Rank::Other;
        let (covers, scoped) = match applies {
            Applies::Always => (self.covered(folder), !folder.is_empty()),
            Applies::Files(patterns) => {
                let covers = self.matching(folder, Some(&compile_patterns(&patterns)));
                if covers.is_empty() {
                    return;
                }
                notes.push(format!("for files matching {}", listed(&patterns)));
                (covers, true)
            }
            Applies::OnRequest(description) => {
                let description = description.split_whitespace().collect::<Vec<_>>().join(" ");
                notes.push(format!("only if this fits the change: {}", listed(&[description])));
                rank = Rank::Last;
                (self.covered(folder), false)
            }
            Applies::Never => return,
        };
        if !body.trim().is_empty() && self.is_new(&real, &covers) {
            self.push(path, &notes, body, Placement { covers, scoped, rank, folder });
        }
    }

    fn push(&mut self, path: &str, notes: &[String], body: String, placement: Placement<'_>) {
        let label = if notes.is_empty() { path.to_string() } else { format!("{path} ({})", notes.join("; ")) };
        self.docs.push(Doc {
            label,
            body,
            covers: placement.covers,
            scoped: placement.scoped,
            rank: placement.rank,
            before_change: true,
            depth: if placement.folder.is_empty() { 0 } else { placement.folder.split('/').count() },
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

struct Placement<'a> {
    covers: Vec<usize>,
    scoped: bool,
    rank: Rank,
    folder: &'a str,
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
