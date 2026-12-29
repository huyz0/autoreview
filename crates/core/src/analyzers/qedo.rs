//! Checks the Qedo models that a change edits. A Qedo model (`.qed`) says what
//! code may do in small steps, and `qedo check` looks for a run that breaks one
//! of its rules. A rule counts against the change only if it did not fail before.
//!
//! The models come from the reviewed change, so Qedo runs within limits, and
//! only on models of which `qedo links --within` says that they name no file
//! outside of the checkout: Qedo quotes a file that it cannot read as a model.

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use autoreview_schema::{
    AgentFinding, ExecutionConfig, FindingSource, FindingSourceKind, Location, LocationRange, ModelCheck, ModelResult, Severity, Side,
};

use crate::execution::{run_linter_printing, LinterRun};

mod links;
mod outcome;
mod pairs;

use links::{Links, Model};
use outcome::{Failure, Outcome};

pub const TOOL: &str = "qedo";
/// A rule of a model fails, or Qedo finds a deadlock or an error in a step.
pub const FAILS: &str = "qedo-model-fails";
/// Qedo cannot read a model.
pub const MISTAKE: &str = "qedo-model-mistake";

/// How long Qedo goes on after its own limit, as when it prints a long run.
const GRACE: Duration = Duration::from_secs(10);
/// The least time for a model, while there is some left.
const LEAST: Duration = Duration::from_secs(5);

/// More than any time limit that makes sense, and little enough for the clock.
const LONGEST: u64 = 24 * 60 * 60;
/// The most that Qedo may print, as reading it takes several times that memory.
const MOST_OUTPUT: u64 = 64 << 20;

/// The most models that a review checks, and the most names in one sentence.
const MOST_MODELS: usize = 200;
const MOST_NAMES: usize = 10;

/// What a review says about the models that a change edits.
#[derive(Debug, Default)]
pub struct Review {
    pub findings: Vec<AgentFinding>,
    /// Every model that was looked at.
    pub models: Vec<ModelCheck>,
    pub gaps: Vec<Gap>,
}

/// Of a model that no other of before the change goes with.
const NEW: &str = "The model is new, or has a new name and place.";

/// Something that could not be checked.
#[derive(Debug, PartialEq, Eq)]
pub struct Gap {
    pub reason: &'static str,
    pub path: Option<String>,
    pub detail: String,
}

/// Whether a change can edit a model, so that the review has to look.
pub fn edits_models(changed: &[String]) -> bool {
    changed.iter().any(|path| is_model(path))
}

fn is_model(path: &str) -> bool {
    path.ends_with(".qed")
}

/// Compares the models of two checkouts. `changed` are the files of the change.
/// The checks together take at most `time_limit_sec`, and never longer than a
/// linter may by the trusted `execution`.
pub fn compare(base: &Path, head: &Path, changed: &[String], time_limit_sec: u64, execution: &ExecutionConfig) -> Review {
    let longest = Some(execution.linter_timeout_sec).filter(|limit| *limit > 0).unwrap_or(LONGEST);
    let time_limit_sec = time_limit_sec.min(longest).min(LONGEST);
    Checker { program: "qedo", execution, end: Instant::now() + Duration::from_secs(time_limit_sec), time_limit_sec }.compare(base, head, changed)
}

struct Checker<'a> {
    program: &'a str,
    execution: &'a ExecutionConfig,
    /// When the time for all models together is over.
    end: Instant,
    time_limit_sec: u64,
}

impl Checker<'_> {
    fn compare(&self, base: &Path, head: &Path, changed: &[String]) -> Review {
        let mut review = Review::default();
        // As in the rest of a review, no word about generated files. Before the
        // change, a model can have been in such a file.
        let is_written = |path: &str| !autoreview_langsupport::is_not_hand_written(head, path);
        let written: Vec<_> = changed.iter().filter(|path| is_written(path)).cloned().collect();
        let sides = self.links(head, &written).and_then(|after| Ok((after, self.links(base, changed)?)));
        let (after, before) = match sides {
            Ok(sides) => sides,
            Err(gap) => {
                review.gaps.push(gap);
                return review;
            }
        };
        for error in after.errors.iter().filter(|error| written.contains(&error.file)) {
            let detail = format!("Qedo cannot read {}: {}", error.file, error.message);
            review.gaps.push(Gap { reason: "model_unreadable", path: Some(error.file.clone()), detail });
        }
        // One that cannot be read uses nothing.
        let used: BTreeSet<_> = after.models.iter().filter(|model| model.errors.is_empty()).flat_map(|model| &model.reads).collect();
        let pairs = pairs::pairs(&after.models, &before.models).into_iter();
        let mut edited: Vec<_> = pairs.filter(|(model, old)| is_written(&model.file) && old.is_none_or(|old| old.digest != model.digest)).collect();
        // A model of the change itself first, then those that only read an
        // edited file.
        edited.sort_by_key(|(model, _)| (!written.contains(&model.file), &model.file, model.line));
        if edited.len() > MOST_MODELS {
            let detail = format!("The change edits {} Qedo models. Only the first {MOST_MODELS} were checked.", edited.len());
            review.gaps.push(Gap { reason: "check_unfinished", path: None, detail });
            edited.truncate(MOST_MODELS);
        }
        let mut late = Vec::new();
        for (at, (model, old)) in edited.iter().enumerate() {
            let left = self.left();
            if left.is_zero() {
                late.push(model.shown());
                continue;
            }
            let share = (left / (edited.len() - at) as u32).max(LEAST).min(left);
            let mut now = self.check(head, model, share);
            now.only_as_module(used.contains(&model.file));
            let mut then = None;
            if now.is_wrong() {
                let unread = before.errors.iter().find(|error| error.file == model.file);
                then = match (old, unread) {
                    (Some(_), _) if self.left().is_zero() => Some(Outcome::Unknown("there was no time left for it".into())),
                    (Some(old), _) => Some(self.check(base, old, share.min(self.left()))),
                    (None, Some(error)) => Some(Outcome::Unknown(format!("Qedo could not read the file, as {}", error.message))),
                    (None, None) => None,
                };
            }
            if let Some(then) = &mut then {
                then.only_as_module(used.contains(&model.file));
            }
            let moved = old.filter(|old| old.file != model.file).map(|old| old.file.as_str());
            review.add(head, model, now, Before { outcome: then, moved });
        }
        if !late.is_empty() {
            let detail = format!("Qedo had no time left for {} (qedo.timeLimitSec is {}).", some(&late), self.time_limit_sec);
            review.gaps.push(Gap { reason: "check_unfinished", path: None, detail });
        }
        review
    }

    fn left(&self) -> Duration {
        self.end.saturating_duration_since(Instant::now())
    }

    /// Starts Qedo in a checkout. It ends itself after `limit`, or is stopped.
    fn run(&self, root: &Path, arguments: &[String], limit: Duration) -> std::io::Result<LinterRun> {
        let mut config = self.execution.clone();
        config.linter_timeout_sec = (limit + GRACE).as_secs().max(1);
        let mut command = Command::new(self.program);
        run_linter_printing(MOST_OUTPUT, command.args(arguments).current_dir(root), root, &config)
    }

    /// The models of a checkout. The changed ones are also given by name, as
    /// Qedo leaves out folders such as `build`.
    fn links(&self, root: &Path, changed: &[String]) -> Result<Links, Gap> {
        let named = changed.iter().filter(|path| is_model(path) && root.join(path).symlink_metadata().is_ok());
        let mut arguments: Vec<String> = ["links", "--within", ".", "."].map(str::to_owned).into();
        arguments.extend(named.map(|path| format!("./{path}")));
        let left = self.left();
        let gap = |reason, detail: String| Gap { reason, path: None, detail };
        if left.is_zero() {
            let detail = format!("Qedo had no time left to list the models, so they were not checked (qedo.timeLimitSec is {}).", self.time_limit_sec);
            return Err(gap("check_unfinished", detail));
        }
        let run = match self.run(root, &arguments, left) {
            Ok(run) => run,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(gap("tool_unavailable", "The change edits Qedo models, but `qedo` is not installed, so they were not checked.".into()))
            }
            Err(error) => return Err(gap("tool_failed", format!("Qedo could not start: {error}"))),
        };
        if let Some(why) = &run.stopped {
            return Err(gap("tool_failed", format!("Qedo was {} while it listed the models, so they were not checked.", in_words(why))));
        }
        if run.output.status.code() == Some(2) {
            return Err(gap("tool_unavailable", "This version of `qedo` has no `qedo links`, so the models that the change edits were not checked. Install a newer one.".into()));
        }
        links::parse(&run.output.stdout).map_err(|error| gap("tool_failed", format!("Qedo could not list the models: {error:#}")))
    }

    /// A model that cannot be checked leaves the results of the others.
    fn check(&self, root: &Path, model: &Model, limit: Duration) -> Outcome {
        self.try_check(root, model, limit).unwrap_or_else(|error| Outcome::Unknown(format!("{error:#}")))
    }

    fn try_check(&self, root: &Path, model: &Model, limit: Duration) -> anyhow::Result<Outcome> {
        if let Some(error) = model.errors.first() {
            return Ok(Outcome::unread(error, model.line));
        }
        // One of several models is checked by itself, beside its file, so that
        // it finds the files that it names.
        let mut alone = None;
        let mut path = model.file.clone();
        if let Some(text) = &model.text {
            let folder = Path::new(&model.file).parent().unwrap_or(Path::new(""));
            let mut file = tempfile::Builder::new().prefix("autoreview-").suffix(".qed").tempfile_in(root.join(folder)).context("write a model of a file with several")?;
            // Its lines keep their numbers.
            let above = model.text_line.unwrap_or(1).saturating_sub(1) as usize;
            file.write_all(("\n".repeat(above) + text).as_bytes())?;
            let name = file.path().file_name().unwrap_or_default().to_string_lossy();
            path = folder.join(&*name).to_string_lossy().into_owned();
            alone = Some(file);
        }
        let arguments = ["check".into(), "--json".into(), "--time-limit".into(), format!("{}s", limit.as_secs().max(1)), format!("./{path}")];
        let run = self.run(root, &arguments, limit);
        drop(alone);
        let run = run.context("start qedo")?;
        if let Some(why) = &run.stopped {
            return Ok(Outcome::Unknown(format!("Qedo was {}", in_words(why))));
        }
        outcome::parse(&run.output.stdout, model.line).or_else(|_| Ok(Outcome::Unknown(format!("Qedo ended with {} and gave no result that autoreview can read", run.output.status))))
    }
}

/// With the setting that limits Qedo, in the place of that for other tools.
fn in_words(stopped: &str) -> &str {
    if stopped.ends_with("(execution.linterTimeoutSec)") { "stopped, as its time was over (qedo.timeLimitSec)" } else { stopped }
}

/// The first of many names.
fn some(names: &[String]) -> String {
    let more = names.len().saturating_sub(MOST_NAMES);
    let shown = names[..names.len() - more].join(", ");
    if more > 0 { format!("{shown} and {more} more") } else { shown }
}

/// How it was with a model before the change.
struct Before<'a> {
    /// None if the model is new, or it does not matter.
    outcome: Option<Outcome>,
    /// The file it was in, if that is another one.
    moved: Option<&'a str>,
}

impl Review {
    fn add(&mut self, root: &Path, model: &Model, now: Outcome, before: Before<'_>) {
        let then = &before.outcome;
        let (result, detail) = match now {
            Outcome::Unknown(why) => {
                let detail = format!("{} was not checked: {why}.", model.shown());
                self.gaps.push(Gap { reason: "check_unfinished", path: Some(model.file.clone()), detail });
                (ModelResult::Unfinished, why)
            }
            Outcome::Mistake { line, message } => match then {
                Some(Outcome::Mistake { .. }) => (ModelResult::MistakeBefore, message),
                then => {
                    self.findings.push(mistake(root, model, line, &message, then.as_ref()));
                    (ModelResult::Mistake, message)
                }
            },
            Outcome::Checked(mut checked) => {
                if checked.out_of_time {
                    let detail = format!("The check of {} did not finish in its time (qedo.timeLimitSec).", model.shown());
                    self.gaps.push(Gap { reason: "check_unfinished", path: Some(model.file.clone()), detail });
                }
                let (old, new): (Vec<_>, Vec<_>) = std::mem::take(&mut checked.failures).into_iter().partition(|failure| then.as_ref().is_some_and(|then| then.fails(failure)));
                if !new.is_empty() {
                    let detail = names(&new);
                    self.findings.push(fails(root, model, &new, &before));
                    (ModelResult::Fails, detail)
                } else if !old.is_empty() {
                    (ModelResult::FailedBefore, names(&old))
                } else if checked.out_of_time {
                    (ModelResult::Unfinished, format!("no rule failed in the {} state(s) that there was time for", checked.states))
                } else if !checked.unknown.is_empty() {
                    (ModelResult::Unfinished, format!("undecided: {}", some(&checked.unknown)))
                } else if checked.cut_short() {
                    (ModelResult::Unfinished, format!("no rule fails in the {} state(s) that Qedo looks at by default or as the model says ({})", checked.states, checked.bounds.join(", ")))
                } else {
                    let mut detail = match &checked.bounds[..] {
                        [] if checked.waits => "no rule fails".to_owned(),
                        [] => format!("all rules hold in all {} state(s)", checked.states),
                        bounds => format!("no rule fails within the limits of the check ({})", bounds.join(", ")),
                    };
                    if checked.waits {
                        detail += "; it can stop for good by itself, which is left to the models that read it";
                    }
                    (ModelResult::Holds, detail)
                }
            }
        };
        self.models.push(ModelCheck { name: model.name.clone().map(|name| plain(&outcome::short(name))), file: plain(&model.file), line: model.line, result, detail: plain(&detail) });
    }
}

fn names(failures: &[Failure]) -> String {
    some(&failures.iter().map(Failure::shown).collect::<Vec<_>>())
}

/// What to type to see the result, if that is safe: the names are of the
/// reviewed change, and the review does not run Qedo on a file that names one
/// outside of the repository.
fn command(model: &Model) -> Option<String> {
    let strange = |text: &str| text.chars().any(|c| is_hidden(c) || c == '`');
    if model.errors.iter().any(|error| error.starts_with("cannot read ")) || strange(&model.file) {
        return None;
    }
    let quoted = |text: &str| {
        let harmless = text.starts_with(|c: char| c.is_ascii_alphanumeric()) && text.chars().all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c));
        if harmless { text.to_owned() } else { format!("'{}'", text.replace('\'', r"'\''")) }
    };
    let file = if model.file.starts_with('-') { format!("./{}", model.file) } else { model.file.clone() };
    Some(match model.name.as_ref().filter(|_| model.text.is_some()) {
        // Without the name, Qedo would read the other models of the file too.
        Some(name) if strange(name) => return None,
        Some(name) => format!("qedo check --model {} {}", quoted(name), quoted(&file)),
        None => format!("qedo check {}", quoted(&file)),
    })
}

/// Characters that a terminal obeys, or that change the order of the others.
fn is_hidden(c: char) -> bool {
    c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Text of the reviewed change on one line, that neither a terminal obeys nor
/// Markdown turns into code, HTML, a picture, a link with another text or a
/// mention of someone. A plain address stays one.
/// Other text, such as `a < b`, stays as it is.
pub fn plain(text: &str) -> String {
    let mut plain = String::with_capacity(text.len());
    let mut before = ' ';
    let mut rest = text.chars().peekable();
    while let Some(c) = rest.next() {
        let next = rest.peek().copied().unwrap_or(' ');
        match c {
            c if is_hidden(c) => plain.push(' '),
            '`' => plain.push('\''),
            '<' if next.is_alphabetic() || matches!(next, '/' | '!' | '?') => plain.push_str("< "),
            '(' | '[' if before == ']' => plain.extend([' ', c]),
            '@' if next.is_alphanumeric() => plain.push_str("@ "),
            c => plain.push(c),
        }
        before = c;
    }
    plain
}

fn fails(root: &Path, model: &Model, failures: &[Failure], before: &Before<'_>) -> AgentFinding {
    let then = before.outcome.as_ref();
    let held = |failure: &Failure| then.is_some_and(|then| then.held(&failure.rule));
    // One that held before says most, and the shortest run is the easiest to follow.
    let first = failures.iter().min_by_key(|failure| (!held(failure), failure.length)).expect("a rule failed");
    let was = match (then, before.moved) {
        (None, _) => NEW.to_owned(),
        (Some(_), Some(file)) if held(first) => format!("It held in the model of that name in {file} before this change."),
        (Some(_), None) if held(first) => "It held before this change.".to_owned(),
        (Some(Outcome::Checked(then)), _) if then.held.contains(&first.rule) => {
            format!("No run broke it before this change, but that check did not look at everything ({}).", then.limits())
        }
        (Some(then @ Outcome::Checked(_)), _) => match then.failure_like(first).and_then(|failure| failure.reason.as_ref()) {
            Some(reason) => format!("Before this change it failed for another reason: {reason}."),
            None => "The rule is new or has a new name, or was not decided before this change.".to_owned(),
        },
        (Some(Outcome::Mistake { .. }), _) => "Before this change, Qedo could not read the model.".to_owned(),
        (Some(Outcome::Unknown(why)), _) => format!("Whether it held before this change is not known: {why}."),
    };
    let mut message = format!("In the model {}, {} fails. {was}\n\n{}", model.shown(), first.shown(), first.run);
    let others: Vec<_> = failures.iter().filter(|failure| failure.rule != first.rule).map(Failure::shown).collect();
    if !others.is_empty() {
        message += &format!("\n\nAlso failing since this change: {}.", some(&others));
    }
    let title = format!("Model {}: {} fails", model.title(), first.shown());
    // Another model can have the same name.
    let severity = if held(first) && before.moved.is_none() { Severity::High } else { Severity::Medium };
    // A check of Qedo's own has no line, so that its reason tells it from another one.
    let instead = first.reason.as_deref().filter(|_| first.line.is_none());
    finding(root, model, FAILS, severity, title, message, first.line.unwrap_or(model.line), instead)
}

fn mistake(root: &Path, model: &Model, line: u32, message: &str, then: Option<&Outcome>) -> AgentFinding {
    let before = match then {
        None => NEW.to_owned(),
        Some(Outcome::Unknown(why)) => format!("Whether it had one before this change is not known: {why}."),
        Some(_) => "Qedo could check it before this change.".to_owned(),
    };
    let text = format!("The model {} has a mistake: {message}. {before}", model.shown());
    let instead = (line == model.line).then_some(message);
    finding(root, model, MISTAKE, Severity::Medium, format!("Model {} has a mistake: {}", model.title(), outcome::short(message.into())), text, line, instead)
}

/// `instead` stands in the place of the code, for what is not about a line of it.
#[allow(clippy::too_many_arguments)]
fn finding(root: &Path, model: &Model, rule: &str, severity: Severity, title: String, message: String, line: u32, instead: Option<&str>) -> AgentFinding {
    // The text is of the reviewed change. It keeps its lines.
    let mut message = message.lines().map(plain).collect::<Vec<_>>().join("\n");
    if let Some(command) = command(model) {
        message += &format!("\n\nTo see it: `{command}`");
    }
    let snippet = match instead {
        Some(text) => plain(text),
        None => {
            let source = std::fs::read_to_string(root.join(&model.file)).unwrap_or_default();
            source.lines().nth(line.saturating_sub(1) as usize).unwrap_or_default().to_owned()
        }
    };
    AgentFinding {
        source: FindingSource { kind: FindingSourceKind::Analyzer, tool: TOOL.into(), rule_id: Some(rule.into()), aspect: None, backend: None },
        category: "correctness".into(),
        severity,
        confidence: 1.0,
        title: plain(&title),
        message,
        location: Location { path: model.file.clone(), range: LocationRange { start_line: line.max(1), start_col: None, end_line: None, end_col: None }, snippet, side: Side::New },
        related_locations: None,
        suggestion: None,
        tags: None,
        meta: None,
        suggested_patch: None,
    }
}

#[cfg(test)]
mod tests;
