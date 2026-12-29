//! What `qedo check --json` says about a model, and a failing run in words.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use super::links;

/// Qedo's name for the rule that something can always happen.
const DEADLOCK: &str = "the check \"no deadlock\"";
/// The most steps of a run that are shown, from its start and from its end.
const FIRST_STEPS: usize = 10;
const LAST_STEPS: usize = 20;
/// The most of a value or a name that is shown.
const MOST_LETTERS: usize = 200;
/// The most values that a step shows, and the most letters of a run.
const MOST_VALUES: usize = 40;
const MOST_OF_RUN: usize = 12_000;
/// The limit that is part of what a model says (`explore only where`). All others leave out states that
/// it really has, also the range of an `int` and the length of a `list` that Qedo
/// takes when the model names none.
const OWN_LIMIT: &str = "constraint";
/// Qedo's own checks, which come after the rules of the model.
const NO_ERRORS: &str = "no runtime errors";

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Outcome {
    Checked(Checked),
    Mistake { line: u32, message: String },
    /// Why it is not known.
    Unknown(String),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct Checked {
    pub states: u64,
    pub failures: Vec<Failure>,
    /// Rules that no failing run was found for.
    pub held: BTreeSet<String>,
    pub unknown: Vec<String>,
    /// Limits that the check met besides the time, such as `constraint`.
    pub bounds: Vec<String>,
    pub out_of_time: bool,
    /// Whether it stops by itself, which is left to the models that read it.
    pub waits: bool,
    /// Whether anything can happen in it. If not, it is a list of definitions.
    acts: bool,
}

/// A rule that fails, with the shortest run that shows it.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Failure {
    /// What fails in words, such as `the rule "never empty"`.
    pub rule: String,
    pub line: Option<u32>,
    pub length: usize,
    pub run: String,
    /// What Qedo says went wrong at its end.
    pub reason: Option<String>,
}

/// Without each ` (line 5)`.
fn without_lines(text: &str) -> String {
    let mut parts = text.split(" (line ");
    let mut kept = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        match part.split_once(')') {
            Some((number, rest)) if number.chars().all(|c| c.is_ascii_digit()) => kept += rest,
            _ => kept.extend([" (line ", part]),
        }
    }
    kept
}

impl Outcome {
    /// All of it at one line, for a model whose text is not in its file as it is.
    pub fn at(mut self, place: u32) -> Self {
        match &mut self {
            Self::Checked(checked) => {
                for failure in &mut checked.failures {
                    failure.line = None;
                    failure.run = without_lines(&failure.run);
                    failure.reason = failure.reason.as_deref().map(without_lines);
                }
            }
            Self::Mistake { line, .. } => *line = place,
            Self::Unknown(_) => (),
        }
        self
    }

    /// `error` is of `qedo links`, such as `line 3: expected a name`, or
    /// `jar.go:3: …` for a model in comments.
    pub fn unread(error: &str, model: &links::Model) -> Self {
        let line = model.line;
        let own = format!("{}:", model.file);
        let placed = error.strip_prefix("line ").or_else(|| error.strip_prefix(&own)).and_then(|rest| rest.split_once(": "));
        let placed = placed.and_then(|(line, message)| Some((line.parse().ok()?, message)));
        let (line, message) = placed.unwrap_or((line, error));
        // autoreview chose the folder, and the file may just not be there.
        let message = message.replace("it is not in the folder of `--within`", "there is no such file in the repository");
        Self::Mistake { line, message }
    }

    /// Whether the change can be at fault, so that it matters how it was before.
    pub fn is_wrong(&self) -> bool {
        match self {
            Self::Checked(checked) => !checked.failures.is_empty(),
            Self::Mistake { .. } => true,
            Self::Unknown(_) => false,
        }
    }

    /// How the rule of `failure` failed here, if it did.
    pub fn failure_like(&self, failure: &Failure) -> Option<&Failure> {
        match self {
            Self::Checked(checked) => checked.failures.iter().find(|other| other.rule == failure.rule),
            _ => None,
        }
    }

    /// Whether `failure` was there already. All errors in steps fail one check, so
    /// they have to be the same one, apart from the numbers in it.
    pub fn fails(&self, failure: &Failure) -> bool {
        let same = |other: &Failure| failure.line.is_some() || other.kind_of_reason() == failure.kind_of_reason();
        self.failure_like(failure).is_some_and(same)
    }

    pub fn held(&self, rule: &str) -> bool {
        matches!(self, Self::Checked(checked) if !checked.out_of_time && !checked.cut_short() && checked.held.contains(rule))
    }

    /// A module can wait for steps of the models that use it, and a list of
    /// definitions has no steps, so neither has a deadlock.
    pub fn only_as_module(&mut self, used: bool) {
        if let Self::Checked(checked) = self {
            if used || !checked.acts {
                let all = checked.failures.len();
                checked.failures.retain(|failure| failure.rule != DEADLOCK);
                checked.waits = checked.acts && checked.failures.len() < all;
            }
        }
    }
}

impl Failure {
    /// The rule in words that are not too long.
    pub fn shown(&self) -> String {
        short(self.rule.clone())
    }

    fn kind_of_reason(&self) -> Option<String> {
        let reason = self.reason.as_ref()?;
        let mut kind = String::new();
        for c in reason.chars() {
            // The digit of a name such as `x1` stays.
            let in_name = kind.ends_with(|c: char| c.is_alphanumeric() || c == '_');
            if (c != '-' && !c.is_ascii_digit()) || in_name {
                kind.push(c);
            }
        }
        Some(kind)
    }
}

impl Checked {
    /// What ended the check early, or was left out of it.
    pub fn limits(&self) -> String {
        let time = self.out_of_time.then_some("time");
        time.into_iter().chain(self.bounds.iter().map(String::as_str)).collect::<Vec<_>>().join(", ")
    }

    /// Whether there are states that Qedo did not look at.
    pub fn cut_short(&self) -> bool {
        self.bounds.iter().any(|bound| bound != OWN_LIMIT)
    }
}

#[derive(Deserialize)]
struct Document {
    models: Vec<Model>,
    #[serde(default)]
    errors: Vec<Mistake>,
}

#[derive(Deserialize)]
struct Mistake {
    message: String,
    line: u32,
}

#[derive(Deserialize)]
struct Model {
    #[serde(default)]
    sweep: Vec<Named>,
    #[serde(default)]
    properties: Vec<Property>,
    #[serde(default)]
    units: Vec<serde::de::IgnoredAny>,
    check: Check,
}

#[derive(Deserialize)]
struct Named {
    name: String,
    value: Value,
}

#[derive(Deserialize)]
struct Property {
    name: String,
    line: u32,
}

#[derive(Deserialize)]
struct Check {
    states: u64,
    #[serde(default)]
    incomplete: Vec<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    results: Vec<CheckResult>,
}

#[derive(Deserialize)]
struct CheckResult {
    name: String,
    #[serde(default)]
    binding: String,
    verdict: String,
    #[serde(default)]
    trace: Option<Trace>,
}

#[derive(Deserialize)]
struct Trace {
    loop_start: Option<usize>,
    failure: Option<String>,
    #[serde(default)]
    waiting: Vec<String>,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
struct Step {
    text: String,
    state: State,
}

#[derive(Deserialize)]
struct State {
    globals: BTreeMap<String, Value>,
    #[serde(default)]
    monitors: BTreeMap<String, Value>,
    #[serde(default)]
    actors: Vec<Actor>,
    #[serde(default)]
    channels: Vec<Channel>,
}

#[derive(Deserialize)]
struct Actor {
    copy: String,
    vars: BTreeMap<String, Value>,
    /// The step where its process is.
    at: Option<String>,
}

#[derive(Deserialize)]
struct Channel {
    name: String,
    messages: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(tag = "k", rename_all = "lowercase")]
enum Value {
    Bool { v: bool },
    Int { v: i64 },
    None,
    Enum { v: String },
    Variant { v: String, fields: Vec<Field> },
    Actor { v: String },
    Tuple { items: Vec<Value> },
    Record { fields: Vec<Field> },
    Set { items: Vec<Value> },
    List { items: Vec<Value> },
    Map { entries: Vec<(Value, Value)> },
}

#[derive(Deserialize)]
struct Field {
    name: String,
    value: Value,
}

impl std::fmt::Display for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let all = |items: &[Value]| items.iter().map(Value::to_string).collect::<Vec<_>>().join(", ");
        let named = |fields: &[Field]| fields.iter().map(|field| format!("{}: {}", field.name, field.value)).collect::<Vec<_>>().join(", ");
        match self {
            Self::Bool { v } => write!(f, "{v}"),
            Self::Int { v } => write!(f, "{v}"),
            Self::None => write!(f, "none"),
            Self::Enum { v } | Self::Actor { v } => write!(f, "{v}"),
            Self::Variant { v, fields } if fields.is_empty() => write!(f, "{v}"),
            Self::Variant { v, fields } => write!(f, "{v}({})", named(fields)),
            Self::Tuple { items } => write!(f, "({})", all(items)),
            Self::Record { fields } => write!(f, "{{{}}}", named(fields)),
            Self::Set { items } => write!(f, "{{{}}}", all(items)),
            Self::List { items } => write!(f, "[{}]", all(items)),
            Self::Map { entries } => {
                let entries: Vec<_> = entries.iter().map(|(key, value)| format!("{key}: {value}")).collect();
                write!(f, "{{{}}}", entries.join(", "))
            }
        }
    }
}

/// `header` is the line with the name of the model.
pub(super) fn parse(output: &[u8], header: u32) -> anyhow::Result<Outcome> {
    let document: Document = serde_json::from_slice(output)?;
    if let Some(mistake) = document.errors.into_iter().next() {
        return Ok(Outcome::Mistake { line: mistake.line, message: mistake.message });
    }
    anyhow::ensure!(!document.models.is_empty(), "no result");
    let mut checked = Checked::default();
    let mut failures: BTreeMap<String, Failure> = BTreeMap::new();
    let mut unknown = BTreeSet::new();
    let mut bounds = BTreeSet::new();
    // One for each combination of the constants that the model tries.
    for model in document.models {
        if let Some(error) = model.check.error {
            // An error in a first value, which no rule is about.
            return Ok(Outcome::Mistake { line: header, message: error });
        }
        checked.states += model.check.states;
        checked.acts |= !model.units.is_empty();
        for limit in model.check.incomplete {
            // The time is autoreview's own limit.
            if limit == "time" {
                checked.out_of_time = true;
            } else {
                bounds.insert(limit);
            }
        }
        let constants: Vec<_> = model.sweep.iter().map(|constant| format!("{} = {}", constant.name, constant.value)).collect();
        // A rule can have the name of one of Qedo's checks.
        let own = model.check.results.iter().rposition(|result| result.name == NO_ERRORS).unwrap_or(usize::MAX);
        for (at, result) in model.check.results.into_iter().enumerate() {
            let line = model.properties.iter().find(|property| at < own && property.name == result.name).map(|property| property.line);
            // Those without a line are Qedo's own.
            let kind = if line.is_some() { "rule" } else { "check" };
            let rule = format!("the {kind} \"{}\"", result.name);
            match result.verdict.as_str() {
                "fails" => {
                    let length = result.trace.as_ref().map_or(0, |trace| trace.steps.len());
                    if failures.get(&rule).is_none_or(|known| length < known.length) {
                        let run = describe(&constants, &result.binding, result.trace.as_ref());
                        let reason = result.trace.and_then(|trace| trace.failure);
                        failures.insert(rule.clone(), Failure { rule, line, length, run, reason });
                    }
                }
                "unknown" => drop(unknown.insert(rule)),
                _ => drop(checked.held.insert(rule)),
            }
        }
    }
    checked.held.retain(|rule| !failures.contains_key(rule) && !unknown.contains(rule));
    checked.unknown = unknown.into_iter().filter(|rule| !failures.contains_key(rule)).collect();
    checked.failures = failures.into_values().collect();
    checked.bounds = bounds.into_iter().collect();
    Ok(Outcome::Checked(checked))
}

/// A run as a list of steps, each with the values that it changes.
fn describe(constants: &[String], binding: &str, trace: Option<&Trace>) -> String {
    let with: Vec<_> = constants.iter().map(String::as_str).chain(Some(binding).filter(|binding| !binding.is_empty())).collect();
    let mut lines = Vec::new();
    if !with.is_empty() {
        lines.push(format!("With {}:", with.join(", ")));
    }
    let Some(trace) = trace else {
        lines.push("No run does what the rule asks for.".into());
        return lines.join("\n");
    };
    let mut before = BTreeMap::new();
    let left_out = trace.steps.len().saturating_sub(FIRST_STEPS + LAST_STEPS);
    for (at, step) in trace.steps.iter().enumerate() {
        let now = values(&step.state);
        let mut changed: Vec<_> = now.iter().filter(|(name, value)| before.get(*name) != Some(*value)).map(|(name, value)| format!("{} = {}", short(name.clone()), short(value.clone()))).collect();
        if changed.len() > MOST_VALUES {
            let more = changed.len() - MOST_VALUES;
            changed.truncate(MOST_VALUES);
            changed.push(format!("and {more} more"));
        }
        let changed = if changed.is_empty() { "nothing changes".into() } else { changed.join(", ") };
        before = now;
        if left_out > 0 && at == FIRST_STEPS {
            lines.push(format!("… {left_out} more steps …"));
        }
        if at < FIRST_STEPS || at >= FIRST_STEPS + left_out {
            lines.push(format!("{at}. {}: {changed}", step.text));
        }
    }
    if let Some(start) = trace.loop_start {
        lines.push(format!("From here it goes on as after step {start}, forever."));
    }
    lines.extend(trace.failure.iter().chain(&trace.waiting).cloned());
    let run = lines.join("\n");
    match run.char_indices().nth(MOST_OF_RUN) {
        // The reason stays.
        Some((end, _)) => format!("{}…\n{}", &run[..end], short(trace.failure.clone().unwrap_or_default())),
        None => run,
    }
}

fn values(state: &State) -> BTreeMap<String, String> {
    let mut all = BTreeMap::new();
    for (name, value) in state.globals.iter().chain(&state.monitors) {
        all.insert(name.clone(), value.to_string());
    }
    for actor in &state.actors {
        for (name, value) in &actor.vars {
            all.insert(format!("{}.{name}", actor.copy), value.to_string());
        }
        if let Some(at) = &actor.at {
            all.insert(format!("{} is at", actor.copy), at.clone());
        }
    }
    for channel in &state.channels {
        let messages: Vec<_> = channel.messages.iter().map(Value::to_string).collect();
        all.insert(channel.name.clone(), format!("[{}]", messages.join(", ")));
    }
    all
}

pub(super) fn short(text: String) -> String {
    match text.char_indices().nth(MOST_LETTERS) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text,
    }
}
