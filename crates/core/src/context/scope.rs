//! Front matter that limits a context document to some changed paths.

use std::collections::HashMap;

use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use serde_yaml::Value;

/// How an agent's front matter says when a rule applies.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum When {
    /// Claude Code: `paths`.
    Paths,
    /// Cline: `paths`, where an empty list turns the rule off.
    Cline,
    /// Cursor: `alwaysApply`, `globs`, `description`.
    Cursor,
    /// GitHub Copilot: `applyTo`, `excludeAgent`.
    Copilot,
    /// Windsurf, Devin and Antigravity: `trigger`, `globs`, `description`.
    Trigger,
    /// Kiro: `inclusion`, `fileMatchPattern`, `description`.
    Kiro,
    /// The agent has no front matter for this.
    Always,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Applies {
    Always,
    Files(Vec<String>),
    /// The agent decides from this description.
    OnRequest(String),
    Never,
}

/// Splits a leading `---` front matter block from `contents`.
fn split_front_matter(contents: &str) -> Option<(&str, &str)> {
    let rest = contents
        .strip_prefix("---\n")
        .or_else(|| contents.strip_prefix("---\r\n"))?;
    let mut offset = 0;
    for line in rest.split_inclusive('\n') {
        if line.trim_end() == "---" {
            return Some((&rest[..offset], &rest[offset + line.len()..]));
        }
        offset += line.len();
    }
    None
}

/// Reads an agent's front matter: when the rule applies, and the text
/// without it. Text between two `---` lines that is not front matter stays.
pub(super) fn front_matter(when: When, contents: &str) -> (Applies, String) {
    let split = split_front_matter(contents);
    let fields = match split {
        None => HashMap::new(),
        Some((header, _)) if header.trim().is_empty() => HashMap::new(),
        Some((header, _)) => {
            let parsed = serde_yaml::from_str(header).or_else(|_| serde_yaml::from_str(&quoted(header)));
            let Ok(fields) = parsed else {
                return (Applies::Always, contents.to_string());
            };
            fields
        }
    };
    let body = split.map_or(contents, |(_, body)| body.trim_start());
    (applies(when, &fields), body.to_string())
}

fn applies(when: When, fields: &HashMap<String, Value>) -> Applies {
    let text = |name: &str| fields.get(name).and_then(Value::as_str).map(str::trim).unwrap_or_default();
    let on_request = || match text("description") {
        "" => Applies::Never,
        description => Applies::OnRequest(description.to_string()),
    };
    let files = |name: &str| {
        let patterns = fields.get(name).map(patterns).unwrap_or_default();
        if patterns.iter().any(|pattern| matches!(pattern.as_str(), "*" | "**" | "**/*")) {
            return Applies::Always;
        }
        Applies::Files(patterns)
    };
    let nothing = Applies::Files(Vec::new());
    match when {
        When::Always => Applies::Always,
        When::Cline if fields.contains_key("paths") => files("paths"),
        When::Cline => Applies::Always,
        When::Paths => Some(files("paths")).filter(|files| *files != nothing).unwrap_or(Applies::Always),
        When::Cursor => {
            let always = fields.get("alwaysApply");
            if always.is_some_and(|value| value.as_bool() == Some(true) || value.as_str() == Some("true")) {
                return Applies::Always;
            }
            Some(files("globs")).filter(|files| *files != nothing).unwrap_or_else(on_request)
        }
        When::Copilot => {
            if fields.get("excludeAgent").map(patterns).unwrap_or_default().iter().any(|agent| agent == "code-review") {
                return Applies::Never;
            }
            Some(files("applyTo")).filter(|files| *files != nothing).unwrap_or_else(on_request)
        }
        When::Trigger => match text("trigger") {
            "" | "always_on" => Applies::Always,
            "glob" => files("globs"),
            "model_decision" => on_request(),
            _ => Applies::Never,
        },
        When::Kiro => match text("inclusion") {
            "" | "always" => Applies::Always,
            "fileMatch" => files("fileMatchPattern"),
            "auto" => on_request(),
            _ => Applies::Never,
        },
    }
}

/// A list of patterns, or a text with commas between them.
fn patterns(value: &Value) -> Vec<String> {
    match value {
        Value::String(text) => split_patterns(text),
        Value::Sequence(values) => values.iter().filter_map(Value::as_str).flat_map(split_patterns).collect(),
        _ => Vec::new(),
    }
}

/// Splits at the commas that are not inside braces.
fn split_patterns(text: &str) -> Vec<String> {
    let mut depth = 0usize;
    text.split(|character| {
        match character {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        character == ',' && depth == 0
    })
    .map(|pattern| pattern.trim().trim_matches(['"', '\'']).to_string())
    .filter(|pattern| !pattern.is_empty())
    .collect()
}

/// Puts plain values in quotes. Agents accept `globs: *.ts` and
/// `description: Rules: read first`, but neither is valid YAML.
fn quoted(header: &str) -> String {
    let mut lines = Vec::new();
    let mut source = header.lines().peekable();
    while let Some(line) = source.next() {
        let is_item = line.trim_start().starts_with("- ");
        let split = if is_item {
            line.split_once("- ").map(|(indent, value)| (format!("{indent}- "), value))
        } else if line.starts_with(char::is_alphabetic) {
            line.split_once(':').map(|(key, value)| (format!("{key}: "), value))
        } else {
            None
        };
        let Some((start, value)) = split else {
            lines.push(line.to_string());
            continue;
        };
        let mut value = without_comment(value).to_string();
        if value.is_empty() || value.starts_with(['|', '>']) {
            lines.push(line.to_string());
            continue;
        }
        // A list in brackets can go on in the next lines, and so can a text
        // when they are indented.
        while let Some(next) = source.peek() {
            let in_list = value.starts_with('[') && !value.ends_with(']');
            let in_text = next.starts_with([' ', '\t']) && !next.trim_start().starts_with("- ");
            if !in_list && !in_text {
                break;
            }
            value = format!("{value} {}", without_comment(next));
            source.next();
        }
        lines.push(if in_quotes(&value) {
            format!("{start}{value}")
        } else {
            let list = value.strip_prefix('[').and_then(|value| value.strip_suffix(']'));
            format!("{start}'{}'", list.unwrap_or(&value).replace('\'', "''"))
        });
    }
    lines.join("\n")
}

fn without_comment(value: &str) -> &str {
    let value = value.trim();
    if in_quotes(value) || value.starts_with('#') {
        return if value.starts_with('#') { "" } else { value };
    }
    value.split(" #").next().unwrap_or(value).trim_end()
}

/// Whether the value is one text in quotes.
fn in_quotes(value: &str) -> bool {
    ['"', '\''].iter().any(|quote| {
        value.strip_prefix(*quote).and_then(|value| value.strip_suffix(*quote)).is_some_and(|value| !value.contains(*quote))
    })
}

/// Compiles an agent's patterns. As in `.gitignore`, a pattern without `/` matches in
/// every folder, `*` stays in one folder, and the name of a folder covers what
/// is in it.
pub(super) fn compile_patterns(patterns: &[String]) -> GlobSet {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let relative = pattern.trim_start_matches("./").trim_start_matches('/').trim_end_matches('/');
        let anchored = relative.contains('/') || pattern.starts_with('/') || pattern.starts_with("./");
        let pattern = if anchored { relative.to_string() } else { format!("**/{relative}") };
        for pattern in [format!("{pattern}/**"), pattern] {
            if let Ok(glob) = GlobBuilder::new(&pattern).literal_separator(true).build() {
                builder.add(glob);
            }
        }
    }
    builder.build().unwrap_or_default()
}

/// Front matter that a document of a `docs` provider can start with:
///
/// ```text
/// ---
/// paths: ["src/payments/**", "**/*.sql"]
/// ---
/// ```
///
/// A document with `paths` is given to specialists only when the change
/// touches a matching file. This is how a team writes review rules that
/// apply to one part of the codebase, the way OpenCodeReview binds its
/// review checklists to path globs, without spending prompt budget on rules
/// that cannot apply to the change.
#[derive(Debug, serde::Deserialize)]
struct DocScope {
    #[serde(default)]
    paths: Vec<String>,
}

/// Whether a document applies to the change, and its text without any
/// front matter.
#[derive(Debug, PartialEq)]
pub(super) enum ScopedDoc {
    /// No `paths`: the document always applies.
    Unscoped(String),
    /// `paths` matched these changed files, given by their position.
    Matched { content: String, paths: Vec<String>, files: Vec<usize> },
    /// `paths` matched no changed file.
    Skipped,
}

pub(super) fn scope_doc(contents: &str, changed_paths: &[&str]) -> ScopedDoc {
    let Some((header, body)) = split_front_matter(contents) else {
        return ScopedDoc::Unscoped(contents.to_string());
    };
    let Ok(scope) = serde_yaml::from_str::<DocScope>(header) else {
        return ScopedDoc::Unscoped(contents.to_string());
    };
    if scope.paths.is_empty() {
        return ScopedDoc::Unscoped(body.trim_start().to_string());
    }
    let mut builder = GlobSetBuilder::new();
    for pattern in &scope.paths {
        if let Ok(glob) = Glob::new(pattern) {
            builder.add(glob);
        }
    }
    let Ok(matcher) = builder.build() else {
        return ScopedDoc::Skipped;
    };
    let files = changed_paths
        .iter()
        .enumerate()
        .filter(|(_, path)| matcher.is_match(path))
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    if files.is_empty() {
        return ScopedDoc::Skipped;
    }
    ScopedDoc::Matched { content: body.trim_start().to_string(), paths: scope.paths, files }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn front_matter_without_paths_or_unparseable_is_not_a_scope() {
        assert_eq!(
            scope_doc("---\ntitle: notes\n---\nbody", &[]),
            ScopedDoc::Unscoped("body".into())
        );
        let unparseable = "---\npaths: [unterminated\n---\nbody";
        assert_eq!(
            scope_doc(unparseable, &[]),
            ScopedDoc::Unscoped(unparseable.into())
        );
        assert_eq!(scope_doc("plain", &[]), ScopedDoc::Unscoped("plain".into()));
        assert_eq!(
            scope_doc("---\npaths: [\"a/**\"]\n---\nbody", &["b/c"]),
            ScopedDoc::Skipped
        );
    }

    fn files(patterns: &[&str]) -> Applies {
        Applies::Files(patterns.iter().map(|pattern| pattern.to_string()).collect())
    }

    #[test]
    fn each_agents_front_matter_says_when_a_rule_applies() {
        let on_request = Applies::OnRequest("Use: for SQL".into());
        let cases = [
            (When::Paths, "paths: [\"a/**\", 'b/*.ts']", files(&["a/**", "b/*.ts"])),
            (When::Paths, "paths: a/**, src/*.{ts,tsx}", files(&["a/**", "src/*.{ts,tsx}"])),
            (When::Paths, "paths:\n  - **/*.ts\n  - \"b\"", files(&["**/*.ts", "b"])),
            (When::Paths, "paths: []", Applies::Always),
            (When::Paths, "title: x", Applies::Always),
            (When::Paths, "paths: ['**/*']", Applies::Always),
            (When::Cline, "paths: []", files(&[])),
            (When::Cline, "title: x", Applies::Always),
            (When::Cline, "paths: ['a/**']", files(&["a/**"])),
            (When::Cursor, "globs: *.ts,*.tsx # both\nalwaysApply: false", files(&["*.ts", "*.tsx"])),
            (When::Cursor, "globs: [*.ts, \"*.tsx\"]", files(&["*.ts", "*.tsx"])),
            (When::Cursor, "globs: \"*.py\", \"*.pyi\"", files(&["*.py", "*.pyi"])),
            (When::Cursor, "globs: [\n  *.py,\n  *.pyi\n]\nalwaysApply: false", files(&["*.py", "*.pyi"])),
            (When::Copilot, "applyTo: '**/*.py', '**/*.pyi'", files(&["**/*.py", "**/*.pyi"])),
            (When::Cursor, "description: How to write\n  tests\nglobs: *.ts", files(&["*.ts"])),
            (When::Cursor, "description: >\n  How to: write\n  tests\nglobs: *.ts", files(&["*.ts"])),
            (When::Cursor, "globs: [ # these\n  app/[id]/*.ts, # pages\n  *.py\n]", files(&["app/[id]/*.ts", "*.py"])),
            (When::Cursor, "globs:\n  - *.ts\n  - \"*.py\" # all\nalwaysApply: false # no", files(&["*.ts", "*.py"])),
            (When::Trigger, "trigger: \"glob\" # x\nglobs: *.ts", files(&["*.ts"])),
            (When::Trigger, "trigger: 'model_decision' # x\ndescription: Use: for SQL", on_request.clone()),
            (When::Cursor, "globs: \"*.ts\"\ndescription: a: b", files(&["*.ts"])),
            (When::Cursor, "globs: *.ts\nalwaysApply: true", Applies::Always),
            (When::Cursor, "globs: a\nalwaysApply: true", Applies::Always),
            (When::Cursor, "description: Use: for SQL\nglobs:\nalwaysApply: false", on_request.clone()),
            (When::Cursor, "description:\nglobs:\nalwaysApply: false", Applies::Never),
            (When::Copilot, "applyTo: \"**/*.rb,app/**\"", files(&["**/*.rb", "app/**"])),
            (When::Copilot, "applyTo: '**'", Applies::Always),
            (When::Copilot, "applyTo: '**'\nexcludeAgent: \"code-review\"", Applies::Never),
            (When::Copilot, "applyTo: '**'\nexcludeAgent: \"cloud-agent\"", Applies::Always),
            (When::Copilot, "description: 'Use: for SQL'", on_request.clone()),
            (When::Trigger, "trigger: always_on", Applies::Always),
            (When::Trigger, "trigger: glob\nglobs: **/*.test.ts", files(&["**/*.test.ts"])),
            (When::Trigger, "trigger: model_decision\ndescription: Use: for SQL", on_request.clone()),
            (When::Trigger, "trigger: manual\ndescription: x", Applies::Never),
            (When::Kiro, "inclusion: always", Applies::Always),
            (When::Kiro, "inclusion: fileMatch\nfileMatchPattern: \"src/**\"", files(&["src/**"])),
            (When::Kiro, "inclusion: fileMatch\nfileMatchPattern: [\"a\", \"b\"]", files(&["a", "b"])),
            (When::Kiro, "inclusion: auto\nname: sql\ndescription: 'Use: for SQL'", on_request),
            (When::Kiro, "inclusion: manual", Applies::Never),
            (When::Always, "paths: ['a']", Applies::Always),
        ];
        for (when, header, expected) in cases {
            for newline in ["\n", "\r\n"] {
                let text = format!("---\n{header}\n---\n\nBody\n").replace('\n', newline);
                let (applies, body) = front_matter(when, &text);
                assert_eq!(applies, expected, "{when:?} {header}");
                assert_eq!(body.trim_end(), "Body", "{when:?} {header}");
            }
        }
    }

    #[test]
    fn text_without_front_matter_stays_whole() {
        let rulers = "---\nJust text between rulers\n---\nmore";
        assert_eq!(front_matter(When::Paths, rulers), (Applies::Always, rulers.into()));
        assert_eq!(front_matter(When::Kiro, "plain"), (Applies::Always, "plain".into()));
        assert_eq!(front_matter(When::Trigger, "plain"), (Applies::Always, "plain".into()));
        // Cursor and Copilot load such a rule only when someone asks for it.
        assert_eq!(front_matter(When::Cursor, "plain").0, Applies::Never);
        assert_eq!(front_matter(When::Copilot, "---\n---\nplain").0, Applies::Never);
    }

    #[test]
    fn patterns_follow_gitignore_rules() {
        let cases = [
            ("*.ts", "a/b.ts", true),
            ("*.ts", "b.ts", true),
            ("/*.ts", "b.ts", true),
            ("/*.ts", "a/b.ts", false),
            ("./*.ts", "a/b.ts", false),
            ("./src/*.ts", "src/b.ts", true),
            ("src/*.ts", "src/a/b.ts", false),
            ("src/**/*.ts", "src/b.ts", true),
            ("src/**", "src/a/b.ts", true),
            ("src/**", "lib/src/b.ts", false),
            ("src/", "src/a/b.ts", true),
            ("src", "lib/src/b.ts", true),
            ("src/api", "src/api/b.ts", true),
            ("src/api", "src/apis/b.ts", false),
            ("**/*.{ts,tsx}", "a/b.tsx", true),
            ("[broken", "[broken", false),
        ];
        for (pattern, path, expected) in cases {
            assert_eq!(compile_patterns(&[pattern.to_string()]).is_match(path), expected, "{pattern} {path}");
        }
        assert!(compile_patterns(&["[broken".into(), "*.go".into()]).is_match("a.go"));
        assert!(!compile_patterns(&[]).is_match("a.go"));
    }
}
