use std::path::Path;

use autoreview_schema::{AgentFinding, LocationRange};

use super::artifact_policy::{read_snapshot_file, Rule};

pub(super) const RULE: Rule = Rule {
    id: "agent-instructions-invisible-unicode",
    category: "security",
    subcategory: "supply-chain.instruction-integrity",
    tool: "autoreview-agent-instructions",
    title: "Invisible Unicode formatting character in agent instructions",
    reference: "https://unicode.org/faq/unsup_char.html",
    enabled_by: "Recognized repository agent instruction and rule files",
};

pub fn run(root: &Path, paths: &[String]) -> Vec<AgentFinding> {
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for path in paths.iter().filter(|path| instruction_path(path)) {
        let Some(content) = read_snapshot_file(&root, Path::new(path)) else {
            continue;
        };
        for (index, line) in content
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.is_ascii())
        {
            scan_line(path, index as u32 + 1, line, &mut findings);
        }
    }
    findings
}

fn instruction_path(path: &str) -> bool {
    let parts = path.split(['/', '\\']).collect::<Vec<_>>();
    if parts.iter().any(|part| matches!(*part, "" | "." | "..")) {
        return false;
    }
    match parts.as_slice() {
        [".cursorrules" | ".windsurfrules"]
        | [".github", "copilot-instructions.md"]
        | [.., "AGENTS.md" | "CLAUDE.md" | "CLAUDE.local.md"] => true,
        [".github", "instructions", .., name] if name.ends_with(".instructions.md") => true,
        [.., name] => parts.windows(2).any(|pair| match pair {
            [".cursor", "rules"] => name.ends_with(".mdc"),
            [".claude" | ".windsurf", "rules"] => name.ends_with(".md"),
            _ => false,
        }),
        [] => false,
    }
}

fn scan_line(path: &str, line: u32, text: &str, findings: &mut Vec<AgentFinding>) {
    let mut characters = text.char_indices().peekable();
    let mut previous = None;
    while let Some((offset, character)) = characters.next() {
        if line == 1 && offset == 0 && character == '\u{FEFF}' {
            continue;
        }
        let Some(name) = character_name(character) else {
            previous = Some(character);
            continue;
        };
        // Use the text surrounding the whole group as the script context.
        let mut group = vec![(offset, character, name)];
        while let Some(&(offset, character)) = characters.peek() {
            let Some(name) = character_name(character) else {
                break;
            };
            group.push((offset, character, name));
            characters.next();
        }
        let ascii_context = previous.is_none_or(|ch: char| ch.is_ascii())
            && characters.peek().is_none_or(|(_, ch)| ch.is_ascii());
        for (offset, character, name) in group {
            if !ascii_context && matches!(character, '\u{200B}' | '\u{200C}' | '\u{200D}') {
                continue;
            }
            // Include only the visible code point label in the review output.
            let label = format!("U+{:04X} {name}", character as u32);
            findings.push(RULE.finding(
                path,
                LocationRange {
                    start_line: line,
                    end_line: Some(line),
                    start_col: Some(offset as u32 + 1),
                    end_col: Some((offset + character.len_utf8()) as u32 + 1),
                },
                &label,
                format!(
                    "This instruction file contains {label}. Review whether the character is intended and remove it if it is unnecessary."
                ),
            ));
        }
    }
}

fn character_name(character: char) -> Option<&'static str> {
    match character {
        '\u{200B}' => Some("ZERO WIDTH SPACE"),
        '\u{200C}' => Some("ZERO WIDTH NON-JOINER"),
        '\u{200D}' => Some("ZERO WIDTH JOINER"),
        '\u{2063}' => Some("INVISIBLE SEPARATOR"),
        '\u{FEFF}' => Some("ZERO WIDTH NO-BREAK SPACE"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_selected_formatting_characters_only_in_instruction_files() {
        let directory = tempfile::tempdir().unwrap();
        let expected = [
            (".cursorrules", 2, "U+200B"),
            (".github/copilot-instructions.md", 1, "U+200C"),
            (".github/instructions/go.instructions.md", 1, "U+200D"),
            (".cursor/rules/sub/rule.mdc", 1, "U+2063"),
            ("src/AGENTS.md", 1, "U+FEFF"),
        ];
        let files = [
            (".cursorrules", "Example\nLabel\u{200B}\n"),
            (".github/copilot-instructions.md", "Label\u{200C} text\n"),
            (
                ".github/instructions/go.instructions.md",
                "Label\u{200D} text\n",
            ),
            (".cursor/rules/sub/rule.mdc", "Label\u{2063} text\n"),
            ("src/AGENTS.md", "\u{FEFF}Label\u{FEFF} text\n"),
            (
                ".claude/rules/security.md",
                "Example \u{1F469}\u{200D}\u{1F4BB}\n",
            ),
            (".windsurf/rules/example.md", "\u{0645}\u{200C}\u{0646}\n"),
            ("CLAUDE.md", "\u{FEFF}\u{200E}Example\u{200F}\n"),
            ("README.md", "Label\u{2063} text\n"),
            ("fixtures/sample.cursorrules", "Label\u{200B}\n"),
            ("fixtures/sample.mdc", "Label\u{2063}\n"),
            ("fixtures/NOT-AGENTS.md", "Label\u{2063}\n"),
        ];
        let paths = files
            .iter()
            .map(|(path, content)| {
                let absolute = directory.path().join(path);
                std::fs::create_dir_all(absolute.parent().unwrap()).unwrap();
                std::fs::write(absolute, content).unwrap();
                (*path).to_owned()
            })
            .collect::<Vec<_>>();
        let hits = run(directory.path(), &paths);
        assert_eq!(hits.len(), expected.len());
        for (hit, (path, line, label)) in hits.iter().zip(expected) {
            assert_eq!(hit.source.rule_id.as_deref(), Some(RULE.id));
            assert_eq!(hit.location.path, path);
            assert_eq!(hit.location.range.start_line, line);
            assert!(hit.location.snippet.starts_with(label));
            assert!(hit.location.snippet.is_ascii());
            assert!(hit.message.is_ascii());
        }
    }

    #[test]
    fn reports_each_code_point_in_consecutive_formatting_characters() {
        let mut findings = Vec::new();
        scan_line("AGENTS.md", 2, "text\u{200B}\u{200D} end", &mut findings);
        let columns = findings
            .iter()
            .map(|hit| hit.location.range.start_col)
            .collect::<Vec<_>>();
        assert_eq!(columns, [Some(5), Some(8)]);
        assert!(instruction_path(r"docs\.cursor\rules\style.mdc"));
        assert!(!instruction_path("../AGENTS.md"));
        assert!(!instruction_path(
            "foo/.github/instructions/example.instructions.md"
        ));
    }
}
