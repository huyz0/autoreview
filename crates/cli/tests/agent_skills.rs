//! The skills and instructions in this repository work with every coding
//! agent: they are in the shared places, and Claude Code finds them there.

use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display())).replace("\r\n", "\n")
}

fn names(folder: &str) -> Vec<String> {
    let entries = std::fs::read_dir(root().join(folder)).unwrap();
    let mut names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect::<Vec<_>>();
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
    assert_eq!(read(&root().join("CLAUDE.md")).trim(), "@AGENTS.md");
}

#[test]
fn links_in_instructions_and_skills_lead_to_files() {
    let mut files = vec![root().join("AGENTS.md"), root().join("README.md")];
    let mut folders = vec![root().join(".agents/skills"), root().join(".claude/skills"), root().join("docs")];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|extension| extension == "md") {
                files.push(path);
            }
        }
    }
    let mut broken = Vec::new();
    for file in files {
        let text = read(&file);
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
