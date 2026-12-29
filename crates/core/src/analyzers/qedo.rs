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
        let sides = [head, base].map(|root| self.links(root, changed));
        let [after, before] = match sides {
            [Ok(after), Ok(before)] => [after, before],
            [Err(gap), _] | [_, Err(gap)] => {
                review.gaps.push(gap);
                return review;
            }
        };
        for error in after.errors.iter().filter(|error| changed.contains(&error.file)) {
            let detail = format!("Qedo cannot read {}: {}", error.file, error.message);
            review.gaps.push(Gap { reason: "model_unreadable", path: Some(error.file.clone()), detail });
        }
        // One that cannot be read uses nothing.
        let used: BTreeSet<_> = after.models.iter().filter(|model| model.errors.is_empty()).flat_map(|model| &model.reads).collect();
        let pairs = pairs::pairs(&after.models, &before.models);
        // As in the rest of a review, no word about generated files.
        let written = pairs.into_iter().filter(|(model, _)| !autoreview_langsupport::is_not_hand_written(head, &model.file));
        let mut edited: Vec<_> = written.filter(|(model, old)| old.is_none_or(|old| old.digest != model.digest)).collect();
        // A model of the change itself first, then those that only read an
        // edited file.
        edited.sort_by_key(|(model, _)| (!changed.contains(&model.file), &model.file, model.line));
        let mut late = Vec::new();
        for (at, (model, old)) in edited.iter().enumerate() {
            let left = self.end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                late.push(model.shown());
                continue;
            }
            let share = (left / (edited.len() - at) as u32).max(LEAST).min(left);
            let mut now = self.check(head, model, share);
            now.only_as_module(used.contains(&model.file));
            let then = match old {
                Some(old) if now.is_wrong() => {
                    let left = self.end.saturating_duration_since(Instant::now());
                    let mut then = if left.is_zero() { Outcome::Unknown("there was no time left for it".into()) } else { self.check(base, old, share.min(left)) };
                    then.only_as_module(used.contains(&model.file));
                    Some(then)
                }
                _ => None,
            };
            review.add(head, model, now, then);
        }
        if !late.is_empty() {
            let detail = format!("Qedo had no time left for {} (qedo.timeLimitSec is {}).", late.join(", "), self.time_limit_sec);
            review.gaps.push(Gap { reason: "check_unfinished", path: None, detail });
        }
        review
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
        let left = self.end.saturating_duration_since(Instant::now());
        let gap = |reason, detail: String| Gap { reason, path: None, detail };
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
        outcome::parse(&run.output.stdout, model.line).or_else(|_| Ok(Outcome::Unknown(format!("Qedo ended with {}", run.output.status))))
    }
}

/// Without the name of a setting for another tool.
fn in_words(stopped: &str) -> &str {
    stopped.strip_suffix(" (execution.linterTimeoutSec)").unwrap_or(stopped)
}

impl Review {
    fn add(&mut self, root: &Path, model: &Model, now: Outcome, then: Option<Outcome>) {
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
                let (old, new): (Vec<_>, Vec<_>) = std::mem::take(&mut checked.failures).into_iter().partition(|failure| then.as_ref().is_some_and(|then| then.fails(&failure.rule)));
                if !new.is_empty() {
                    let detail = names(&new);
                    self.findings.push(fails(root, model, &new, then.as_ref()));
                    (ModelResult::Fails, detail)
                } else if !old.is_empty() {
                    (ModelResult::FailedBefore, names(&old))
                } else if checked.out_of_time {
                    (ModelResult::Unfinished, format!("no rule failed in the {} state(s) that there was time for", checked.states))
                } else if !checked.unknown.is_empty() {
                    (ModelResult::Unfinished, format!("undecided: {}", checked.unknown.join(", ")))
                } else if checked.cut_short() {
                    (ModelResult::Unfinished, format!("no rule fails in the {} state(s) that Qedo looks at by default or as the model says ({})", checked.states, checked.bounds.join(", ")))
                } else if checked.waits {
                    (ModelResult::Holds, "no rule fails; it can stop for good by itself, which is left to the models that read it".into())
                } else if !checked.bounds.is_empty() {
                    (ModelResult::Holds, format!("no rule fails within the limits of the check ({})", checked.bounds.join(", ")))
                } else {
                    (ModelResult::Holds, format!("all rules hold in all {} state(s)", checked.states))
                }
            }
        };
        self.models.push(ModelCheck { name: model.name.as_deref().map(plain), file: plain(&model.file), line: model.line, result, detail: plain(&detail) });
    }
}

fn names(failures: &[Failure]) -> String {
    failures.iter().map(|failure| failure.rule.as_str()).collect::<Vec<_>>().join(", ")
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
    Some(match model.name.as_ref().filter(|name| model.text.is_some() && !strange(name)) {
        Some(name) => format!("qedo check --model {} {}", quoted(name), quoted(&file)),
        None => format!("qedo check {}", quoted(&file)),
    })
}

/// Characters that a terminal obeys, or that change the order of the others.
fn is_hidden(c: char) -> bool {
    c.is_control() || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Text of the reviewed change on one line, that neither a terminal obeys nor
/// Markdown turns into code, HTML, a picture, a link or a mention of someone.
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

fn fails(root: &Path, model: &Model, failures: &[Failure], then: Option<&Outcome>) -> AgentFinding {
    let held = |failure: &Failure| then.is_some_and(|then| then.held(&failure.rule));
    // One that held before says most, and the shortest run is the easiest to follow.
    let first = failures.iter().min_by_key(|failure| (!held(failure), failure.length)).expect("a rule failed");
    let before = match then {
        None => NEW.to_owned(),
        Some(_) if held(first) => "It held before this change.".to_owned(),
        Some(Outcome::Checked(then)) if then.held.contains(&first.rule) => format!("No run broke it before this change, but that check did not look at everything ({}).", then.limits()),
        Some(Outcome::Checked(_)) => "The rule is new or has a new name, or was not decided before this change.".to_owned(),
        Some(Outcome::Mistake { .. }) => "Before this change, Qedo could not read the model.".to_owned(),
        Some(Outcome::Unknown(why)) => format!("Whether it held before this change is not known: {why}."),
    };
    let mut message = format!("In the model {}, {} fails. {before}\n\n{}", model.shown(), first.rule, first.run);
    let others: Vec<_> = failures.iter().filter(|failure| failure.rule != first.rule).map(|failure| failure.rule.as_str()).collect();
    if !others.is_empty() {
        message += &format!("\n\nAlso failing since this change: {}.", others.join(", "));
    }
    let title = format!("Model {}: {} fails", model.title(), first.rule);
    let severity = if held(first) { Severity::High } else { Severity::Medium };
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
