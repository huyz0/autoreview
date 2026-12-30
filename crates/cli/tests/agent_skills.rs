//! The skills and instructions in this repository work with every coding
//! agent: they are in the shared places, and Claude Code finds them there.

use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display())).replace("\r\n", "\n")
}

fn names(folder: &str) -> Vec<String> {
    let entries = std::fs::read_dir(root().join(folder)).unwrap();
    let folders = entries.map(|entry| entry.unwrap()).filter(|entry| entry.path().is_dir());
    let mut names = folders.map(|entry| entry.file_name().into_string().unwrap()).collect::<Vec<_>>();
    names.sort();
    names
}

fn front_matter(text: &str) -> &str {
    text.strip_prefix("---\n").and_then(|text| text.split_once("\n---\n")).expect("front matter").0
}

#[test]
fn claude_code_finds_every_shared_skill() {
    let skills = names(".agents/skills");
    assert!(skills.len() >= 3);
    assert_eq!(names(".claude/skills"), skills);
    for name in skills {
        let skill = read(&root().join(".agents/skills").join(&name).join("SKILL.md"));
        let pointer = read(&root().join(".claude/skills").join(&name).join("SKILL.md"));
        assert_eq!(front_matter(&pointer), front_matter(&skill), "{name}");
        assert!(front_matter(&skill).starts_with(&format!("name: {name}\n")));
        assert!(pointer.contains(&format!("](../../../.agents/skills/{name}/SKILL.md)")), "{name}");
    }
}

#[test]
fn agents_with_their_own_file_name_get_the_shared_instructions() {
    assert_eq!(read(&root().join("CLAUDE.md")).trim(), "@AGENTS.md");
    assert_eq!(read(&root().join("GEMINI.md")).trim(), "@./AGENTS.md");
}

/// The Markdown files that Git tracks, so that notes of a developer don't count.
fn tracked_documents() -> Vec<PathBuf> {
    let paths = ["AGENTS.md", "README.md", ".agents/*.md", ".claude/*.md", "docs/*.md"];
    let output = Command::new("git").arg("-C").arg(root()).args(["ls-files", "-z", "--"]).args(paths).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let files = String::from_utf8(output.stdout).unwrap();
    files.split('\0').filter(|file| !file.is_empty()).map(|file| root().join(file)).filter(|file| file.exists()).collect()
}

fn without_code_blocks(text: &str) -> String {
    let mut in_code = false;
    let outside = text.lines().filter(|line| {
        let is_fence = line.trim_start().starts_with("```");
        in_code ^= is_fence;
        !in_code && !is_fence
    });
    outside.collect::<Vec<_>>().join("\n")
}

#[test]
fn links_in_instructions_and_skills_lead_to_files() {
    let files = tracked_documents();
    assert!(files.len() > 5);
    let mut broken = Vec::new();
    for file in files {
        let text = without_code_blocks(&read(&file));
        for link in text.split("](").skip(1).filter_map(|rest| rest.split(')').next()) {
            let target = link.split('#').next().unwrap_or_default();
            if target.is_empty() || target.contains("://") || target.contains(char::is_whitespace) || target.starts_with("mailto:") {
                continue;
            }
            if !file.parent().unwrap().join(target).exists() {
                broken.push(format!("{}: {link}", file.display()));
            }
        }
    }
    assert!(broken.is_empty(), "{}", broken.join("\n"));
}
