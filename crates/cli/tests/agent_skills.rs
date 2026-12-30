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

/// The files that Git tracks, so that a developer's own notes and skills don't count.
fn tracked(paths: &[&str]) -> Vec<String> {
    let output = Command::new("git").arg("-C").arg(root()).args(["ls-files", "-z", "--"]).args(paths).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let files = String::from_utf8(output.stdout).unwrap();
    files.split('\0').filter(|file| !file.is_empty() && root().join(file).exists()).map(str::to_string).collect()
}

/// The names of the skills in a folder.
fn names(folder: &str) -> Vec<String> {
    let files = tracked(&[folder]);
    let below = files.iter().filter_map(|file| file.strip_prefix(folder)?.strip_prefix('/')?.split_once('/'));
    let mut names = below.map(|(name, _)| name.to_string()).collect::<Vec<_>>();
    names.sort();
    names.dedup();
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
fn links_in_documents_lead_to_files() {
    let files = tracked(&["*.md"]);
    assert!(files.len() > 5);
    let mut broken = Vec::new();
    for file in files {
        let text = without_code_blocks(&read(&root().join(&file)));
        for link in text.split("](").skip(1).filter_map(|rest| rest.split(')').next()) {
            let target = link.split('#').next().unwrap_or_default();
            if target.is_empty() || target.contains("://") || target.contains(char::is_whitespace) || target.starts_with("mailto:") {
                continue;
            }
            let path = root().join(&file).parent().unwrap().join(target);
            // People copy the skills into their own project.
            let leaves_skills = file.starts_with(".agents/skills/")
                && !path.canonicalize().is_ok_and(|path| path.starts_with(root().join(".agents/skills").canonicalize().unwrap()));
            if !path.exists() || leaves_skills {
                broken.push(format!("{file}: {link}"));
            }
        }
    }
    assert!(broken.is_empty(), "{}", broken.join("\n"));
}
