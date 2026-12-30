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
/// "Don't". The title of the document does not count, because it is often the
/// file's name.
#[derive(PartialEq)]
struct Key {
    headings: Vec<String>,
    text: String,
}

/// The sections that are in the prompt, and the changed files they are for.
#[derive(Default)]
pub(super) struct Given(Vec<(Key, Vec<usize>)>);

impl Given {
    /// The document without the sections that are given already for all the
    /// files it is about.
    pub(super) fn without_repeats(&self, doc: &Doc) -> String {
        let sections = sections(&doc.body);
        let repeated = |section: &Section| {
            self.0.iter().any(|(key, covers)| {
                *key == section.key && doc.covers.iter().all(|file| covers.contains(file))
            })
        };
        let mut keep = sections.iter().map(|section| !section.key.text.is_empty() && !repeated(section)).collect::<Vec<_>>();
        if (0..keep.len()).all(|index| keep[index] || sections[index].key.text.is_empty()) {
            return doc.body.clone();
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
        self.0.extend(sections.into_iter().map(|section| (section.key, doc.covers.clone())));
    }
}

fn heading(line: &str) -> Option<(usize, &str)> {
    let level = line.bytes().take_while(|byte| *byte == b'#').count();
    let text = &line[level..];
    ((1..=6).contains(&level) && text.starts_with([' ', '\t'])).then(|| (level, text.trim()))
}

fn sections(body: &str) -> Vec<Section> {
    let mut sections: Vec<Section> = Vec::new();
    let mut above: Vec<(usize, String)> = Vec::new();
    for (line, outside_code) in body.split_inclusive('\n').zip(lines_outside_code(body)) {
        let found = outside_code.and_then(heading);
        if let Some((level, text)) = found {
            above.retain(|(other, _)| *other < level);
            let is_title = level == 1 && sections.iter().all(|section| section.text.trim().is_empty());
            above.push((level, if is_title { String::new() } else { text.to_string() }));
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
