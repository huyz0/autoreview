use std::path::Path;

use autoreview_schema::{AgentFinding, Location, LocationRange, Side};

use super::Rule;

const CSRF_REQUIRED_CONTENT_TYPES: &[&str] = &[
    "application/x-www-form-urlencoded",
    "multipart/form-data",
    "text/plain",
];

pub(super) const CSRF_HEADERS_BYPASS: Rule = Rule {
    id: "scala-play-csrf-bypass-header-without-content-type-protection",
    category: "security",
    subcategories: &["csrf"],
    title: "Play CSRF bypass header lacks the expected Content-Type blacklist",
    message: "This Play CSRF bypass header is configured without the full Content-Type blacklist expected to block cross-site form requests.",
    reference: "https://www.playframework.com/documentation/2.8.x/Migration25#CSRF-changes",
};

pub(super) const SESSION_COOKIE_SECURE_DISABLED: Rule = Rule {
    id: "scala-play-session-cookie-secure-disabled",
    category: "security",
    subcategories: &["web.cookie-security"],
    title: "Play session cookie explicitly disables Secure",
    message: "This Play session configuration sets the cookie Secure flag to false. Enable it when serving the session over HTTPS.",
    reference: "https://www.playframework.com/documentation/2.8.x/SettingsSession#Session-Configuration",
};

pub(super) fn run(root: &Path, paths: &[String]) -> Vec<AgentFinding> {
    let Some(root) = root.canonicalize().ok() else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for path in paths {
        if Path::new(path).extension().and_then(|extension| extension.to_str()) != Some("conf") {
            continue;
        }
        let Some(source) = super::super::artifact_policy::read_snapshot_file(&root, Path::new(path))
        else {
            continue;
        };
        // Includes can contribute later HOCON overrides that this bounded
        // local-file parser cannot resolve. Skip this file rather than
        // treating its partial view as the effective configuration.
        if source
            .lines()
            .map(strip_comment)
            .any(is_include)
        {
            continue;
        }
        if !source.contains("play.filters.csrf") && !source.contains("session") {
            continue;
        }
        let config = parse(&source);
        findings.extend(inspect_csrf(path, &source, &config));
        findings.extend(inspect_session_cookie(path, &source, &config));
    }
    findings
}

#[derive(Clone, Debug)]
struct Entry {
    path: Vec<String>,
    value: Value,
    line: u32,
}

#[derive(Clone, Debug)]
enum Value {
    String(String),
    Bool(bool),
    Array(Vec<String>),
    Other,
}

#[derive(Clone, Debug)]
struct ObjectSpan {
    path: Vec<String>,
    start_line: u32,
    end_line: u32,
}

#[derive(Clone, Debug)]
struct OpenObject {
    path: Vec<String>,
    start_line: u32,
}

#[derive(Default)]
struct Config {
    entries: Vec<Entry>,
    objects: Vec<ObjectSpan>,
}

fn parse(source: &str) -> Config {
    let lines: Vec<_> = source.lines().collect();
    let mut config = Config::default();
    let mut stack: Vec<OpenObject> = Vec::new();
    let mut line_index = 0;
    while line_index < lines.len() {
        let line_number = line_index as u32 + 1;
        let code = strip_comment(lines[line_index]).trim();
        if code.is_empty() {
            line_index += 1;
            continue;
        }
        let mut rest = code;
        while rest.starts_with('}') {
            close_object(&mut stack, &mut config.objects, line_number);
            rest = rest[1..].trim_start();
        }
        if rest.is_empty() {
            line_index += 1;
            continue;
        }

        if let Some(equals) = find_unquoted(rest, '=') {
            let key = rest[..equals].trim().trim_end_matches('+').trim();
            let value = rest[equals + 1..].trim();
            if let Some(trailing) = value.strip_prefix('{') {
                let path = joined_path(&stack, key);
                stack.push(OpenObject {
                    path,
                    start_line: line_number,
                });
                let trailing = trailing.trim();
                if trailing.starts_with('}') {
                    close_object(&mut stack, &mut config.objects, line_number);
                }
                line_index += 1;
                continue;
            }
            if value.starts_with('[') {
                let mut contents = String::new();
                let mut balance = 0_i32;
                loop {
                    let fragment = if line_index == (line_number - 1) as usize {
                        value
                    } else {
                        strip_comment(lines[line_index]).trim()
                    };
                    balance += bracket_delta(fragment);
                    contents.push_str(fragment);
                    contents.push('\n');
                    if balance <= 0 || line_index + 1 >= lines.len() {
                        break;
                    }
                    line_index += 1;
                }
                config.entries.push(Entry {
                    path: joined_path(&stack, key),
                    value: Value::Array(quoted_values(&contents)),
                    line: line_number,
                });
                line_index += 1;
                continue;
            }
            if let Some(value) = scalar(value) {
                config.entries.push(Entry {
                    path: joined_path(&stack, key),
                    value,
                    line: line_number,
                });
            }
            line_index += 1;
            continue;
        }

        if let Some(brace) = find_unquoted(rest, '{') {
            let key = rest[..brace].trim();
            if !key.is_empty() {
                stack.push(OpenObject {
                    path: joined_path(&stack, key),
                    start_line: line_number,
                });
                let trailing = rest[brace + 1..].trim();
                if trailing.starts_with('}') {
                    close_object(&mut stack, &mut config.objects, line_number);
                }
            }
        }
        line_index += 1;
    }
    while !stack.is_empty() {
        close_object(&mut stack, &mut config.objects, lines.len() as u32);
    }
    config
}

fn inspect_csrf(path: &str, source: &str, config: &Config) -> Vec<AgentFinding> {
    let prefix = ["play", "filters", "csrf", "header", "bypassHeaders"];
    config
        .entries
        .iter()
        .filter(|entry| {
            entry.path.len() == prefix.len() + 1
                && entry.path[..prefix.len()]
                    .iter()
                    .map(String::as_str)
                    .eq(prefix)
                && ((entry.path.last().is_some_and(|key| key == "X-Requested-With")
                    && matches!(&entry.value, Value::String(value) if value == "*"))
                    || (entry.path.last().is_some_and(|key| key == "Csrf-Token")
                        && matches!(&entry.value, Value::String(value) if !value.is_empty())))
                && !has_complete_csrf_blacklist(config, source, entry.line)
        })
        .map(|entry| {
            CSRF_HEADERS_BYPASS.finding(
                location_for_line(path, source, entry.line),
                Vec::new(),
            )
        })
        .collect()
}

fn has_complete_csrf_blacklist(config: &Config, source: &str, line: u32) -> bool {
    let csrf_path = ["play", "filters", "csrf"];
    // HOCON merges repeated object declarations and may combine values across
    // them. This bounded parser does not resolve the effective merged config,
    // so do not report from a file with repeated CSRF scopes or blacklist keys.
    if config
        .objects
        .iter()
        .filter(|object| object.path.iter().map(String::as_str).eq(csrf_path))
        .count()
        > 1
        || config
            .entries
            .iter()
            .filter(|entry| {
                entry
                    .path
                    .iter()
                    .map(String::as_str)
                    .eq(["play", "filters", "csrf", "contentType", "blackList"])
            })
            .count()
            > 1
    {
        return true;
    }
    let Some(scope) = config
        .objects
        .iter()
        .filter(|object| {
            object.path.iter().map(String::as_str).eq(csrf_path)
                && object.start_line <= line
                && line <= object.end_line
        })
        .min_by_key(|object| object.end_line.saturating_sub(object.start_line))
    else {
        return false;
    };
    let blacklist_path = ["play", "filters", "csrf", "contentType", "blackList"];
    let mut lists = config.entries.iter().filter(|entry| {
        entry.line >= scope.start_line
            && entry.line <= scope.end_line
            && entry.path.iter().map(String::as_str).eq(blacklist_path)
    });
    let Some(entry) = lists.next() else {
        return false;
    };
    if array_contains_substitution(source, entry.line) {
        return true;
    }
    let Value::Array(items) = &entry.value else {
        return false;
    };
    lists.next().is_none()
        && CSRF_REQUIRED_CONTENT_TYPES
            .iter()
            .all(|required| items.iter().any(|value| value == required))
}

fn inspect_session_cookie(path: &str, source: &str, config: &Config) -> Vec<AgentFinding> {
    let canonical: Vec<_> = config
        .entries
        .iter()
        .filter(|entry| {
            entry
                .path
                .iter()
                .map(String::as_str)
                .eq(["play", "http", "session", "secure"])
        })
        .collect();
    let legacy: Vec<_> = config
        .entries
        .iter()
        .filter(|entry| entry.path.iter().map(String::as_str).eq(["session", "secure"]))
        .collect();
    if canonical.len() == 1 && legacy.is_empty() {
        return canonical
            .into_iter()
            .filter(|entry| matches!(entry.value, Value::Bool(false)))
            .map(|entry| {
                SESSION_COOKIE_SECURE_DISABLED.finding(
                    location_for_line(path, source, entry.line),
                    Vec::new(),
                )
            })
            .collect();
    }
    if !canonical.is_empty() {
        // Conflicting canonical/legacy spellings or repeated assignments need
        // full HOCON resolution to determine the effective value.
        return Vec::new();
    }
    let has_play_setting = config.entries.iter().any(|entry| {
        entry.path.first().is_some_and(|component| component == "play")
    });
    if !has_play_setting {
        return Vec::new();
    }
    // Repeated `session` objects merge and repeated scalar values are
    // last-wins. Without full HOCON resolution, only classify a single
    // unambiguous session object and secure assignment.
    if config
        .objects
        .iter()
        .filter(|object| object.path.iter().map(String::as_str).eq(["session"]))
        .count()
        != 1
        || config
            .entries
            .iter()
            .filter(|entry| entry.path.iter().map(String::as_str).eq(["session", "secure"]))
            .count()
            != 1
    {
        return Vec::new();
    }
    config
        .entries
        .iter()
        .filter(|entry| {
            entry.path.iter().map(String::as_str).eq(["session", "secure"])
                && matches!(&entry.value, Value::Bool(false))
                && config.objects.iter().any(|object| {
                    object.path.iter().map(String::as_str).eq(["session"])
                        && object.start_line <= entry.line
                        && entry.line <= object.end_line
                })
        })
        .map(|entry| {
            SESSION_COOKIE_SECURE_DISABLED.finding(
                location_for_line(path, source, entry.line),
                Vec::new(),
            )
        })
        .collect()
}

fn array_contains_substitution(source: &str, start_line: u32) -> bool {
    let lines: Vec<_> = source.lines().collect();
    let Some(start) = start_line.checked_sub(1).map(|line| line as usize) else {
        return false;
    };
    let mut balance = 0_i32;
    for (index, line) in lines.iter().enumerate().skip(start) {
        let code = strip_comment(line);
        if code.contains("${") {
            return true;
        }
        balance += bracket_delta(code);
        if index == start && balance <= 0 {
            return false;
        }
        if index > start && balance <= 0 {
            break;
        }
    }
    false
}

fn is_include(line: &str) -> bool {
    let line = line.trim_start();
    line.strip_prefix("include")
        .is_some_and(|rest| {
            rest.starts_with('(') || rest.chars().next().is_some_and(char::is_whitespace)
        })
}

fn joined_path(stack: &[OpenObject], key: &str) -> Vec<String> {
    stack
        .last()
        .map(|frame| frame.path.clone())
        .unwrap_or_default()
        .into_iter()
        .chain(
            key.split('.')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(|part| part.trim_matches(['"', '\'']).to_owned()),
        )
        .collect()
}

fn close_object(stack: &mut Vec<OpenObject>, objects: &mut Vec<ObjectSpan>, end_line: u32) {
    if let Some(object) = stack.pop() {
        objects.push(ObjectSpan {
            path: object.path,
            start_line: object.start_line,
            end_line,
        });
    }
}

fn scalar(value: &str) -> Option<Value> {
    let value = value.split('}').next()?.trim().trim_end_matches(',').trim();
    if value == "false" {
        return Some(Value::Bool(false));
    }
    if value == "true" {
        return Some(Value::Bool(true));
    }
    if let Some(string) = quoted_values(value).first() {
        return Some(Value::String(string.clone()));
    }
    (!value.is_empty()).then_some(Value::Other)
}

fn quoted_values(value: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut quoted = false;
    let mut escaped = false;
    let mut current = String::new();
    for ch in value.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            if quoted {
                values.push(std::mem::take(&mut current));
            }
            quoted = !quoted;
        } else if quoted {
            current.push(ch);
        }
    }
    values
}

fn bracket_delta(value: &str) -> i32 {
    let mut quoted = false;
    let mut escaped = false;
    let mut delta = 0;
    for ch in value.chars() {
        if escaped {
            escaped = false;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        } else if !quoted {
            delta += match ch {
                '[' => 1,
                ']' => -1,
                _ => 0,
            };
        }
    }
    delta
}

fn find_unquoted(value: &str, needle: char) -> Option<usize> {
    let mut quoted = false;
    let mut escaped = false;
    for (index, ch) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        } else if !quoted && ch == needle {
            return Some(index);
        }
    }
    None
}

fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let ch = bytes[index] as char;
        if escaped {
            escaped = false;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        } else if !quoted
            && (ch == '#' || ch == '/' && bytes.get(index + 1) == Some(&b'/'))
        {
            return &line[..index];
        }
        index += 1;
    }
    line
}

fn location_for_line(path: &str, source: &str, line: u32) -> Location {
    Location {
        path: path.into(),
        range: LocationRange {
            start_line: line,
            end_line: Some(line),
            ..Default::default()
        },
        snippet: source.lines().nth(line.saturating_sub(1) as usize).unwrap_or("").into(),
        side: Side::New,
    }
}
