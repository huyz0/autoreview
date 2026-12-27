//! Rebuilds the patch that a reviewer wrote. A model gets line numbers wrong,
//! and git then takes the nearest place that looks alike, which can be another
//! function. So only the lines that the patch replaces count, and they must
//! stand in the file exactly once. The patch that comes out is autoreview's
//! own, as for the edits of the fixer.

use std::path::Path;

use super::fix::unproven_file;
use crate::text_edits::unified_diff;

/// The lines that one hunk replaces, each with its line ending.
#[derive(Default)]
struct Hunk {
    old: Vec<String>,
    new: Vec<String>,
}

/// `patch` as a clean diff of `path`, which must be all that it edits. The
/// error says why it can't be used.
pub fn rebuild(checkout: &Path, path: &str, patch: &str) -> Result<String, String> {
    if let Some(why) = unproven_file(checkout, path) {
        return Err(why);
    }
    let content = std::fs::read_to_string(checkout.join(path)).map_err(|err| format!("{path} could not be read: {err}"))?;
    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let mut edits = Vec::new();
    for hunk in hunks(path, patch)? {
        if hunk.old.is_empty() {
            return Err(format!("it adds lines without saying where in {path}"));
        }
        let found: Vec<usize> = lines.windows(hunk.old.len()).enumerate().filter(|(_, window)| *window == hunk.old).map(|(at, _)| at).collect();
        match found[..] {
            [at] => edits.push((at, hunk)),
            [] => return Err(format!("the lines it replaces are not in {path}: {}", quote(&hunk.old.concat()))),
            _ => return Err(format!("the lines it replaces are in {path} {} times: {}", found.len(), quote(&hunk.old.concat()))),
        }
    }
    edits.sort_by_key(|(at, _)| *at);
    let (mut after, mut next) = (String::new(), 0);
    for (at, hunk) in edits {
        if at < next {
            return Err(format!("it changes the same lines of {path} twice"));
        }
        after.push_str(&lines[next..at].concat());
        after.push_str(&hunk.new.concat());
        next = at + hunk.old.len();
    }
    after.push_str(&lines[next..].concat());
    if after == content {
        return Err("it changes nothing".into());
    }
    unified_diff(path, &content, &after).ok_or_else(|| format!("{path} must not be empty"))
}

/// The start of a text from the patch, short enough for one sentence.
fn quote(text: &str) -> String {
    let first = text.trim().lines().next().unwrap_or_default().trim_end();
    let short: String = first.chars().take(80).collect();
    format!("`{short}{}`", if short.len() < text.trim().len() { "…" } else { "" })
}

#[derive(PartialEq)]
enum At {
    /// Before the first file.
    Start,
    /// After `diff --git`, which the names of a file must follow.
    Named,
    /// After the names, which hunks follow.
    File,
    Hunk,
}

/// The hunks of `patch`. Anything but edits of `path` is an error, so that no
/// part of a patch gets lost.
fn hunks(path: &str, patch: &str) -> Result<Vec<Hunk>, String> {
    let mut hunks: Vec<Hunk> = Vec::new();
    let mut state = At::Start;
    // Models often end a patch with empty lines. Between other lines, one
    // stands for an empty line of the file.
    let mut blank: Vec<&str> = Vec::new();
    let lines: Vec<&str> = patch.split_inclusive('\n').collect();
    let mut rest = lines.as_slice();
    while let [line, after @ ..] = rest {
        rest = after;
        let empty = line.trim_end_matches(['\r', '\n']).is_empty();
        if let (true, [new, hunk, ..]) = (line.starts_with("--- "), after) {
            if new.starts_with("+++ ") && hunk.starts_with("@@ ") {
                check_names(path, line, new)?;
                state = At::File;
                rest = &after[1..];
                continue;
            }
        }
        if line.starts_with("diff ") && state != At::Named {
            state = At::Named;
        } else if line.starts_with("@@ ") && matches!(state, At::File | At::Hunk) {
            state = At::Hunk;
            blank.clear();
            hunks.push(Hunk::default());
        } else if let (At::Hunk, Some(hunk)) = (&state, hunks.last_mut()) {
            if empty {
                blank.push(line);
                continue;
            }
            for line in blank.drain(..) {
                hunk.old.push(line.into());
                hunk.new.push(line.into());
            }
            let (mark, text) = line.split_at_checked(1).unwrap_or(("", line));
            if mark == "\\" || !line.ends_with('\n') {
                // Often wrong, and then it isn't clear what should end the file.
                return Err(format!("it says that a line of {path} has no line ending"));
            }
            if !matches!(mark, " " | "-" | "+") {
                return Err(format!("it can't be read: {}", quote(line)));
            }
            if mark != "+" {
                hunk.old.push(text.into());
            }
            if mark != "-" {
                hunk.new.push(text.into());
            }
        } else if !empty && !line.starts_with("index ") {
            return Err(format!("it can't be read, or does more than edit {path}: {}", quote(line)));
        }
    }
    if state == At::Named || hunks.is_empty() {
        return Err(format!("it can't be read, or does more than edit {path}"));
    }
    Ok(hunks)
}

/// `--- a/pkg/x.go` and `+++ pkg/x.go`, maybe with a time after a tab.
fn check_names(path: &str, old: &str, new: &str) -> Result<(), String> {
    let name = |header: &str| header[4..].split('\t').next().unwrap_or_default().trim_end_matches(['\r', '\n']).to_string();
    let plain = |name: &str| name.strip_prefix("a/").or(name.strip_prefix("b/")).unwrap_or(name).to_string();
    let is_path = |name: &String| name == path || plain(name) == path;
    let (old, new) = (name(old), name(new));
    if is_path(&old) && is_path(&new) {
        return Ok(());
    }
    Err(match (old.as_str(), new.as_str()) {
        ("/dev/null", _) => format!("it creates {}", plain(&new)),
        (_, "/dev/null") => format!("it deletes {}", plain(&old)),
        _ => format!("it changes {}, not only {path}", plain(if is_path(&old) { &new } else { &old })),
    })
}

#[cfg(test)]
mod tests;
