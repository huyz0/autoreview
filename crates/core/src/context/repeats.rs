//! Leaves out what an earlier document already told the reviewer. Many
//! projects keep the same text in the files of several agents.

use super::doc::Doc;
use super::instructions::lines_outside_code;
use super::TRUNCATED;

/// A heading with the text up to the next heading.
struct Section {
    /// 0 for the text before the first heading.
    level: usize,
    text: String,
    key: Key,
}

/// What makes two sections the same: the headings they stand under, and the
/// text. Two sections with the same text can mean the opposite under "Do" and
/// "Don't". Words such as "Claude" or "Instructions" in the title of the
/// document do not count, because copies differ in them.
#[derive(PartialEq)]
struct Key {
    headings: Vec<String>,
    text: String,
}

/// The sections that are in the prompt, and the changed files they are for.
#[derive(Default)]
pub(super) struct Given(Vec<(Key, Source)>);

struct Source {
    covers: Vec<usize>,
    before_change: bool,
}

impl Given {
    /// The document without the sections that are given already for all the
    /// files it is about.
    pub(super) fn without_repeats(&self, doc: &Doc) -> String {
        let sections = sections(&doc.body);
        let repeated = |section: &Section| {
            self.0.iter().any(|(key, source)| {
                *key == section.key
                    && (source.before_change || !doc.before_change)
                    && doc.covers.iter().all(|file| source.covers.contains(file))
            })
        };
        let mut keep = sections.iter().map(|section| !repeated(section)).collect::<Vec<_>>();
        if keep.iter().all(|keep| *keep) {
            return doc.body.clone();
        }
        for (keep, section) in keep.iter_mut().zip(&sections) {
            // A title such as "Claude Code" alone says nothing.
            *keep &= !section.key.headings.is_empty() || !section.key.text.is_empty();
        }
        // A section needs the headings it stands under, with their text.
        for index in 0..sections.len() {
            if !keep[index] {
                continue;
            }
            let mut level = sections[index].level;
            for above in (0..index).rev() {
                if sections[above].level < level && sections[above].level > 0 {
                    keep[above] = true;
                    level = sections[above].level;
                }
            }
        }
        let kept = sections.iter().zip(&keep).filter(|(_, keep)| **keep);
        kept.map(|(section, _)| section.text.as_str()).collect::<String>().trim_end().to_string()
    }

    /// Notes what the prompt now has of `doc`.
    pub(super) fn record(&mut self, doc: &Doc, content: &str) {
        let mut sections = sections(content.strip_suffix(TRUNCATED).unwrap_or(content));
        if content.ends_with(TRUNCATED) {
            // The last one is not complete.
            sections.pop();
        }
        let source = || Source { covers: doc.covers.clone(), before_change: doc.before_change };
        self.0.extend(sections.into_iter().map(|section| (section.key, source())));
    }
}

fn heading(line: &str) -> Option<(usize, &str)> {
    let level = line.bytes().take_while(|byte| *byte == b'#').count();
    let text = &line[level..];
    ((1..=6).contains(&level) && text.starts_with([' ', '\t'])).then(|| (level, text.trim()))
}

/// What a title says besides that it is a title of instructions for an agent.
pub(super) fn title_words(title: &str) -> String {
    const COMMON: &[&str] = &[
        "agent", "agents", "ai", "and", "assistant", "assistants", "claude", "cline", "code", "codex", "coding",
        "context", "conventions", "copilot", "cursor", "cursorrules", "devin", "file", "for", "gemini", "github",
        "guide", "guidelines", "instructions", "junie", "kiro", "md", "project", "repository", "review", "roo",
        "rules", "the", "this", "windsurf", "zed",
    ];
    let words = title.split(|character: char| !character.is_alphanumeric() && character != '\'').map(str::to_lowercase);
    words.filter(|word| !word.is_empty() && !COMMON.contains(&word.as_str())).collect::<Vec<_>>().join(" ")
}

fn sections(body: &str) -> Vec<Section> {
    let mut sections: Vec<Section> = Vec::new();
    let mut above: Vec<(usize, String)> = Vec::new();
    for (line, outside_code) in body.split_inclusive('\n').zip(lines_outside_code(body)) {
        let found = outside_code.and_then(heading);
        if let Some((level, text)) = found {
            above.retain(|(other, _)| *other < level);
            let is_title = level == 1 && sections.iter().all(|section| section.text.trim().is_empty());
            above.push((level, if is_title { title_words(text) } else { text.to_string() }));
        }
        if found.is_some() || sections.is_empty() {
            let headings = above.iter().map(|(_, text)| text.clone()).filter(|text| !text.is_empty()).collect();
            let level = found.map_or(0, |(level, _)| level);
            sections.push(Section { level, text: String::new(), key: Key { headings, text: String::new() } });
        }
        if let Some(section) = sections.last_mut() {
            section.text.push_str(line);
            if found.is_none() {
                for word in line.split_whitespace() {
                    section.key.text.push_str(word);
                    section.key.text.push(' ');
                }
            }
        }
    }
    sections
}
