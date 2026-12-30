//! Runs real code in the orders of calls that a Qedo model allows. The model says
//! what each call does to the state of a unit, and what a caller sees after it.
//! `qedo` checks the model and gives all of its states; from these come sequences
//! of calls with what must be seen after each. A test in the project's language
//! runs them, so that it can be seen where the code does something else.
//!
//! The text of a model comes from an AI that has read a stranger's change. So
//! only declarations are allowed that name no other file, and Qedo runs within
//! limits.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::process::Command;

use anyhow::Context as _;
use autoreview_schema::ExecutionConfig;
use serde::Deserialize;
use serde_json::Value;

use super::linter::{run_linter_printing, LinterRun};

mod loops;

pub use loops::{has_loop, with_loop, Loop, LOOP_MARKER};

/// How to write a model, for an AI.
pub const GUIDE: &str = include_str!("steps/guide.md");

/// The most states and steps of a model, and the most lines of a table.
const MOST_STATES: usize = 10_000;
const MOST_EDGES: usize = 100_000;
/// The most calls with different arguments.
const MOST_CALLS: usize = 200;
/// The longest text of what is seen. The loops cut what the code gives there.
const MOST_SEEN: usize = 300;
pub const MOST_LINES: usize = 5000;
/// How many calls a random sequence has, or more to get to the farthest state.
const WALK: usize = 14;
const LONGEST_WALK: usize = 50;
const TIME_LIMIT_SEC: u64 = 20;
const MOST_OUTPUT: u64 = 64 << 20;
/// The most calls of a sequence that a text names, and of one to make shorter.
const MOST_NAMED: usize = 50;
/// All else could name a file, or has no meaning for calls in a fixed order.
const ALLOWED: [&str; 7] = ["model", "const", "type", "var", "def", "action", "expect"];
/// A call that no unit has. The test must not take it.
pub const UNKNOWN: &str = "autoreview_unknown";

/// Why a model can't be used.
#[derive(Debug)]
pub enum Unusable {
    /// The writer can correct that.
    Model(String),
    /// Qedo isn't there, or can't run.
    Tool(String),
}

/// The states of a model and what each call does.
#[derive(Debug)]
pub struct Steps {
    /// What a caller sees in each state, as text, one for each observed variable.
    seen: Vec<Vec<String>>,
    /// Such as `push 1 true`.
    calls: Vec<String>,
    /// By state and call. None if the model leaves the call out there.
    next: Vec<Vec<Option<usize>>>,
}

/// Calls of a new unit, by their numbers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sequence(pub Vec<usize>);

/// What a test runs: sequences one after the other, each with a line for the new
/// unit and one for each call.
#[derive(Debug)]
pub struct Table {
    pub text: String,
    /// The sequence and its step (0 is the new unit) of each line, from line 1.
    places: Vec<(usize, usize)>,
    pub sequences: Vec<Sequence>,
    /// How many of `sequences` are of the model. Those after them must fail, or
    /// else the test doesn't compare.
    pub checks_from: usize,
}

/// What became of a sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Went {
    AsExpected,
    /// The step where it was not, and what was seen instead.
    Otherwise(usize, String),
    /// The run ended before it, or in it for another reason.
    NotRun,
}

impl Went {
    fn otherwise(&self) -> Option<(usize, &str)> {
        match self {
            Self::Otherwise(step, got) => Some((*step, got)),
            _ => None,
        }
    }
}

/// Calls after which something else is seen since the change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Difference {
    pub sequence: Sequence,
    pub before: String,
    pub after: String,
    /// Whether the model says what was seen before.
    pub is_by_model: bool,
}

#[derive(Deserialize)]
struct Report {
    #[serde(default)]
    models: Vec<Checked>,
    #[serde(default)]
    errors: Vec<Mistake>,
}

#[derive(Deserialize)]
struct Mistake {
    #[serde(default)]
    text: String,
    message: String,
}

#[derive(Deserialize)]
struct Checked {
    check: Check,
}

#[derive(Deserialize)]
struct Check {
    states: usize,
    steps: usize,
    incomplete: Vec<Value>,
    all_hold: bool,
}

#[derive(Deserialize)]
struct Generated {
    types: BTreeMap<String, Value>,
    tests: Vec<Test>,
}

#[derive(Deserialize)]
struct Test {
    steps: Vec<Step>,
}

#[derive(Deserialize)]
struct Step {
    #[serde(default)]
    init: bool,
    #[serde(default)]
    step: String,
    #[serde(default)]
    args: Arguments,
    #[serde(default)]
    open: Value,
    state: BTreeMap<String, Value>,
}

/// Values in the order in which the action declares them. A map would sort them by
/// name.
#[derive(Default)]
struct Arguments(Vec<Value>);

impl<'de> Deserialize<'de> for Arguments {
    fn deserialize<D: serde::Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        struct InOrder;
        impl<'de> serde::de::Visitor<'de> for InOrder {
            type Value = Arguments;
            fn expecting(&self, to: &mut std::fmt::Formatter) -> std::fmt::Result {
                to.write_str("arguments by name")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(self, mut map: M) -> Result<Arguments, M::Error> {
                let mut values = Vec::new();
                while let Some((_, value)) = map.next_entry::<serde::de::IgnoredAny, Value>()? {
                    values.push(value);
                }
                Ok(Arguments(values))
            }
        }
        from.deserialize_map(InOrder)
    }
}

/// Whether `qedo` can be started.
pub fn is_installed() -> bool {
    Command::new("qedo").arg("--version").stdin(std::process::Stdio::null()).output().is_ok_and(|output| output.status.success())
}

/// Why the text of a model has something that isn't allowed. Qedo skips a `\r` at
/// the start of a line, so only spaces and tabs make one that continues another.
fn forbidden(model: &str) -> Option<String> {
    let starts = model.lines().filter(|line| line.starts_with(|c: char| !matches!(c, ' ' | '\t' | '#' | ')' | ']' | '}')));
    let mut words = starts.map(|line| line.split(|c: char| !c.is_alphanumeric() && c != '_').next().unwrap_or(""));
    let word = words.find(|word| !ALLOWED.contains(word))?;
    Some(format!("A line starts with `{word}`, but only these declarations are allowed: {}.", ALLOWED.join(", ")))
}

fn qedo(dir: &Path, arguments: &[&str], config: &ExecutionConfig) -> Result<LinterRun, Unusable> {
    let mut config = config.clone();
    config.linter_timeout_sec = 3 * TIME_LIMIT_SEC;
    let run = run_linter_printing(MOST_OUTPUT, Command::new("qedo").args(arguments).current_dir(dir), dir, &config);
    let run = run.map_err(|err| Unusable::Tool(format!("`qedo` could not start: {err}")))?;
    match run.stopped {
        Some(why) => Err(Unusable::Model(format!("The model is too large for Qedo, which was {why}. Use fewer or smaller values."))),
        None => Ok(run),
    }
}

/// The end of what Qedo says about a model that is wrong.
fn said(run: &LinterRun) -> String {
    let text = format!("{}{}", String::from_utf8_lossy(&run.output.stdout), String::from_utf8_lossy(&run.output.stderr));
    text.chars().take(4000).collect()
}

/// Checks a model and reads its states. `observed` are the variables that a caller
/// sees.
pub fn read_model(model: &str, observed: &[String], config: &ExecutionConfig) -> Result<Steps, Unusable> {
    if let Some(problem) = forbidden(model) {
        return Err(Unusable::Model(problem));
    }
    let tool = |err: anyhow::Error| Unusable::Tool(format!("{err:#}"));
    let dir = tempfile::tempdir().context("make a directory for the model").map_err(tool)?;
    std::fs::write(dir.path().join("model.qed"), format!("{model}\n\ncheck:\n    deadlock off\n")).context("write the model").map_err(tool)?;
    let (limit, states) = (format!("{TIME_LIMIT_SEC}s"), (MOST_STATES + 1).to_string());
    let run = qedo(dir.path(), &["check", "--json", "--time-limit", &limit, "--max-states", &states, "--no-symmetry", "model.qed"], config)?;
    let report: Report = serde_json::from_slice(&run.output.stdout).with_context(|| format!("read what `qedo check` says: {}", said(&run))).map_err(tool)?;
    if !report.errors.is_empty() {
        let errors: Vec<_> = report.errors.iter().take(8).map(|error| if error.text.is_empty() { &error.message } else { &error.text }).map(String::as_str).collect();
        return Err(Unusable::Model(format!("Qedo can't read the model:\n{}", errors.join("\n"))));
    }
    let [Checked { check }] = report.models.as_slice() else {
        return Err(Unusable::Model("Write exactly one model.".into()));
    };
    if check.states > MOST_STATES || check.steps > MOST_EDGES {
        return Err(Unusable::Model(too_large(&format!("{MOST_STATES} states or {MOST_EDGES} steps"))));
    }
    if check.all_hold && !check.incomplete.is_empty() {
        return Err(Unusable::Model(too_large(&format!("Qedo can check in {TIME_LIMIT_SEC} seconds"))));
    }
    if !check.all_hold {
        let plain = qedo(dir.path(), &["check", "--time-limit", &limit, "--max-states", &states, "--no-symmetry", "model.qed"], config)?;
        return Err(Unusable::Model(format!("Qedo finds that the model doesn't keep its own rules:\n{}", said(&plain))));
    }
    let run = qedo(dir.path(), &["tests", "--cover", "transitions", "--max", "1000000", "model.qed"], config)?;
    match serde_json::from_slice::<Generated>(&run.output.stdout) {
        Ok(generated) => Steps::new(generated, observed).map_err(Unusable::Model),
        Err(_) => Err(Unusable::Model(format!("Qedo can't make tests of the model:\n{}", said(&run)))),
    }
}

fn too_large(than: &str) -> String {
    format!("The model has more than {than}. Leave out what the changed lines don't depend on: first a key, a value, a call or a variable that only repeats what others say. Keep the number of items and the calls that the changed lines need to go wrong.")
}

/// A value as the test writes it, or `None` for one that it has no way to write.
fn text(value: &Value) -> Option<String> {
    match value {
        Value::Null => Some("none".into()),
        Value::Bool(_) | Value::Number(_) => Some(value.to_string()),
        Value::String(name) if name.chars().all(|c| c.is_alphanumeric() || c == '_') => Some(name.clone()),
        Value::Array(items) => Some(format!("[{}]", items.iter().map(text).collect::<Option<Vec<_>>>()?.join(","))),
        // `gave(v: 1)` is written `gave(1)`.
        Value::Object(variant) if variant.len() == 1 => {
            let (name, fields) = variant.iter().next()?;
            let fields = fields.as_object().filter(|fields| fields.len() == 1)?;
            Some(format!("{name}({})", text(fields.values().next()?)?))
        }
        _ => None,
    }
}

/// Whether [`text`] can write all values of a type, without a doubt about their
/// order.
fn has_text(kind: &Value) -> bool {
    match kind {
        Value::String(_) => true,
        Value::Object(kind) => match kind.iter().next() {
            Some((name, of)) if name == "list" || name == "optional" => has_text(of),
            Some((name, of)) if name == "variant" => {
                let mut fields = of.as_object().into_iter().flat_map(|variants| variants.values());
                fields.all(|fields| fields.as_object().is_some_and(|fields| fields.len() <= 1 && fields.values().all(has_text)))
            }
            _ => false,
        },
        _ => false,
    }
}

impl Steps {
    fn new(generated: Generated, observed: &[String]) -> Result<Self, String> {
        if observed.is_empty() {
            return Err("`observe` names no variable.".into());
        }
        for name in observed {
            let kind = generated.types.get(name).ok_or_else(|| format!("`observe` names `{name}`, which is no variable of the model."))?;
            if !has_text(kind) {
                return Err(format!("`observe` names `{name}`, but only variables can be observed that are true or false, a number, a name, a name with one value such as `gave(v: 1..2)`, a list of these, or `none`. Leave it out, or observe something simpler."));
            }
        }
        let mut states: HashMap<String, usize> = HashMap::new();
        let (mut seen, mut calls, mut numbers) = (Vec::new(), Vec::<String>::new(), HashMap::<String, usize>::new());
        let mut edges: HashMap<(usize, usize), usize> = HashMap::new();
        let mut first = None;
        for test in generated.tests {
            let mut at = 0;
            for step in test.steps {
                if !matches!(step.open, Value::Null | Value::Bool(false)) {
                    return Err(format!("The action `{}` has a choice of its own. What happens must follow from the state and the arguments: make the choice an argument.", step.step));
                }
                if step.step == "new" {
                    return Err("No action can be called `new`, which stands for a new unit in the test. Choose another name.".into());
                }
                let key = serde_json::to_string(&step.state).unwrap_or_default();
                let to = *states.entry(key).or_insert(seen.len());
                if to == seen.len() {
                    let all: Vec<_> = observed.iter().map(|name| step.state.get(name).and_then(text).unwrap_or_default()).collect();
                    if all.join(" | ").len() > MOST_SEEN {
                        return Err(format!("What is seen after a call has more than {MOST_SEEN} letters. Observe less, or use shorter names or lists."));
                    }
                    seen.push(all);
                }
                if step.init {
                    if *first.get_or_insert(to) != to {
                        return Err("The model has several first states. Give each variable one first value.".into());
                    }
                } else {
                    let arguments = step.args.0.iter().map(text).collect::<Option<Vec<_>>>();
                    let arguments = arguments.filter(|all| all.iter().all(|one| !one.contains(' ')));
                    let arguments = arguments.ok_or_else(|| format!("The arguments of `{}` have to be simple values: true or false, numbers or names.", step.step))?;
                    let call = [vec![step.step.clone()], arguments].concat().join(" ");
                    let number = *numbers.entry(call.clone()).or_insert(calls.len());
                    if number == calls.len() {
                        calls.push(call);
                        if calls.len() > MOST_CALLS {
                            return Err(too_large(&format!("{MOST_CALLS} different calls with their arguments")));
                        }
                    }
                    if *edges.entry((at, number)).or_insert(to) != to {
                        return Err(format!("`{}` can lead to several states. What happens must follow from the state and the arguments.", calls[number]));
                    }
                }
                at = to;
            }
        }
        if calls.is_empty() || seen.len() < 2 {
            return Err("Nothing ever changes in the model.".into());
        }
        if first != Some(0) {
            return Err("The model has no first state.".into());
        }
        let mut next = vec![vec![None; calls.len()]; seen.len()];
        for ((state, call), to) in edges {
            next[state][call] = Some(to);
        }
        Ok(Self { seen, calls, next })
    }

    pub fn states(&self) -> usize {
        self.seen.len()
    }

    /// The states that a sequence goes through, from the first, if the model has it.
    fn try_path(&self, sequence: &Sequence) -> Option<Vec<usize>> {
        let mut path = vec![0];
        for &call in &sequence.0 {
            path.push(self.next[path[path.len() - 1]][call]?);
        }
        Some(path)
    }

    /// As [`Self::try_path`], for one that was made from the model.
    fn path(&self, sequence: &Sequence) -> Vec<usize> {
        self.try_path(sequence).unwrap_or_else(|| vec![0])
    }

    /// The steps of a sequence, as state and call.
    fn taken(&self, sequence: &Sequence) -> Vec<(usize, usize)> {
        self.path(sequence).into_iter().zip(sequence.0.iter().copied()).collect()
    }

    /// The calls that a state has, with where they lead.
    fn calls_in(&self, state: usize) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.next[state].iter().enumerate().filter_map(|(call, to)| to.map(|to| (call, to)))
    }

    /// The calls that a new unit has, such as `push 1, pop`.
    pub fn first_calls(&self) -> String {
        self.calls_in(0).take(30).map(|(call, _)| self.calls[call].as_str()).collect::<Vec<_>>().join(", ")
    }

    /// The sequence that a text such as `new, push 1, pop` names, if the model has it.
    pub fn sequence(&self, text: &str) -> Option<Sequence> {
        // The items of a list have commas between them too.
        let mut depth = 0;
        let calls = text.split(|c: char| {
            depth += i32::from(matches!(c, '[' | '(')) - i32::from(matches!(c, ']' | ')'));
            c == ',' && depth == 0
        });
        let plain = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ").replace(", ", ",");
        let calls = calls.map(plain).enumerate().filter(|(at, call)| !(*at == 0 && call == "new") && !call.is_empty());
        let calls = calls.take(MOST_NAMED + 1);
        let sequence = Sequence(calls.map(|(_, call)| self.calls.iter().position(|known| *known == call)).collect::<Option<_>>()?);
        (sequence.0.len() <= MOST_NAMED && self.try_path(&sequence).is_some()).then_some(sequence)
    }

    /// Such as `push 1, pop`.
    pub fn in_words(&self, sequence: &Sequence) -> String {
        sequence.0.iter().map(|&call| self.calls[call].as_str()).collect::<Vec<_>>().join(", ")
    }

    /// What is seen at the end of a sequence, by the model.
    pub fn end_of(&self, sequence: &Sequence) -> String {
        self.seen[self.path(sequence)[sequence.0.len()]].join(" | ")
    }

    /// Where a sequence first goes otherwise on head than on base, if it does.
    pub fn difference(&self, sequence: &Sequence, base: &Went, head: &Went) -> Option<Difference> {
        let (base, head) = match (base, head) {
            (Went::NotRun, _) | (_, Went::NotRun) => return None,
            (base, head) => (base.otherwise(), head.otherwise()),
        };
        let step = base.iter().chain(&head).map(|(step, _)| *step).min()?.min(sequence.0.len());
        let sequence = Sequence(sequence.0[..step].to_vec());
        let seen = |side: Option<(usize, &str)>| match side {
            Some((at, got)) if at == step => got.to_string(),
            _ => self.end_of(&sequence),
        };
        let (before, after) = (seen(base), seen(head));
        let is_by_model = before == self.end_of(&sequence);
        (before != after).then_some(Difference { sequence, before, after, is_by_model })
    }

    /// The table of one sequence, after which `seen` has to be seen.
    pub fn table_of(&self, sequence: &Sequence, seen: &str) -> String {
        let table = self.table(vec![sequence.clone()], false).text;
        let mut lines: Vec<&str> = table.lines().collect();
        let last = lines.pop().unwrap_or_default();
        let call = last.split(" | ").next().unwrap_or_default();
        lines.into_iter().map(|line| format!("{line}\n")).collect::<String>() + &format!("{call} | {seen}\n")
    }

    /// `first`, then all sequences of the longest length for which they fit into a
    /// third of `lines`, up to that of the random ones, then random ones, which prefer calls that no sequence has
    /// made in that state. The same each time.
    pub fn sequences(&self, first: Vec<Sequence>, lines: usize) -> Vec<Sequence> {
        let size = |sequences: &[Sequence]| sequences.iter().map(|sequence| sequence.0.len() + 1).sum::<usize>();
        let walk = (self.shortest().1 + 4).clamp(WALK, LONGEST_WALK);
        let mut every = vec![Sequence(Vec::new())];
        for _ in 0..walk {
            // One after which nothing can be called stays as it is.
            let longer: Vec<_> = every
                .iter()
                .flat_map(|begin| {
                    let state = self.path(begin)[begin.0.len()];
                    let next: Vec<_> = self.calls_in(state).map(|(call, _)| Sequence([begin.0.as_slice(), &[call]].concat())).collect();
                    if next.is_empty() { vec![begin.clone()] } else { next }
                })
                .take(lines)
                .collect();
            if size(&longer) > lines / 3 || longer == every {
                break;
            }
            every = longer;
        }
        let mut all = first;
        all.extend(every.into_iter().filter(|sequence| !sequence.0.is_empty()));
        let mut used = size(&all);
        let mut made: HashSet<(usize, usize)> = all.iter().flat_map(|sequence| self.taken(sequence)).collect();
        let mut random = Random(0x9E37_79B9_7F4A_7C15);
        while used + walk < lines {
            let (mut state, mut calls) = (0, Vec::new());
            for _ in 0..walk {
                let here: Vec<_> = self.calls_in(state).collect();
                if here.is_empty() {
                    break;
                }
                let new: Vec<_> = here.iter().copied().filter(|&(call, _)| !made.contains(&(state, call))).collect();
                let among = if new.is_empty() || random.below(3) == 0 { &here } else { &new };
                let (call, to) = among[random.below(among.len())];
                made.insert((state, call));
                calls.push(call);
                state = to;
            }
            used += calls.len() + 1;
            all.push(Sequence(calls));
        }
        let mut found = HashSet::new();
        all.retain(|sequence| found.insert(sequence.clone()));
        all
    }

    /// How many of the model's steps the sequences take, and of how many.
    pub fn covered(&self, sequences: &[Sequence]) -> (usize, usize) {
        let taken: HashSet<(usize, usize)> = sequences.iter().flat_map(|sequence| self.taken(sequence)).collect();
        (taken.len(), (0..self.seen.len()).map(|state| self.calls_in(state).count()).sum())
    }

    /// The table of `sequences`. With `checks`, sequences follow that must fail: for
    /// each observed variable one with another value than the model's at its last
    /// step, and one with an unknown call.
    pub fn table(&self, sequences: Vec<Sequence>, checks: bool) -> Table {
        let mut table = Table { text: String::new(), places: Vec::new(), checks_from: sequences.len(), sequences };
        for number in 0..table.sequences.len() {
            let path = self.path(&table.sequences[number]);
            table.add(number, self, &path, None);
        }
        if checks {
            for (variable, sequence) in self.changing() {
                table.sequences.push(sequence);
                let number = table.sequences.len() - 1;
                let path = self.path(&table.sequences[number]);
                table.add(number, self, &path, Some(variable));
            }
            table.sequences.push(Sequence(Vec::new()));
            let number = table.sequences.len() - 1;
            table.add(number, self, &[0], None);
            table.text.push_str(&format!("{UNKNOWN} | {}\n", self.seen[0].join(" | ")));
            table.places.push((number, 1));
        }
        table
    }

    /// For each state the last call of a shortest way there, with the state before it,
    /// and how many calls the farthest state needs. The states in the order of the
    /// number of calls.
    #[allow(clippy::type_complexity)]
    fn shortest(&self) -> (Vec<Option<(usize, usize)>>, usize, Vec<usize>) {
        let (mut last, mut depth) = (vec![None; self.seen.len()], vec![0; self.seen.len()]);
        let (mut order, mut at) = (vec![0], 0);
        while at < order.len() {
            let state = order[at];
            at += 1;
            for (call, to) in self.calls_in(state) {
                if to != 0 && last[to].is_none() {
                    (last[to], depth[to]) = (Some((state, call)), depth[state] + 1);
                    order.push(to);
                }
            }
        }
        (last, order.last().map_or(0, |&state| depth[state]), order)
    }

    /// For each observed variable the shortest sequence after which it is
    /// another than at first, or an empty one if it never changes, or only far away.
    fn changing(&self) -> Vec<(usize, Sequence)> {
        let (last, _, order) = self.shortest();
        let way = |mut state: usize| {
            let mut calls = Vec::new();
            while let Some((before, call)) = last[state] {
                calls.push(call);
                state = before;
            }
            calls.reverse();
            Sequence(calls)
        };
        let find = |variable: usize| order.iter().find(|&&state| self.seen[state][variable] != self.seen[0][variable]).map(|&state| way(state));
        let near = |variable: usize| find(variable).filter(|sequence| sequence.0.len() <= LONGEST_WALK).unwrap_or(Sequence(Vec::new()));
        (0..self.seen[0].len()).map(|variable| (variable, near(variable))).collect()
    }

    /// Shorter sequences than `sequence`, which failed at its last step: without one
    /// or several calls before that, shortest first. None for one that is very long.
    pub fn shorter(&self, sequence: &Sequence, most: usize) -> Vec<Sequence> {
        if sequence.0.len() > MOST_NAMED {
            return Vec::new();
        }
        let last = sequence.0.len().saturating_sub(1);
        let mut found = Vec::new();
        for size in (1..=last).rev() {
            for from in 0..=last - size {
                found.push(Sequence([&sequence.0[..from], &sequence.0[from + size..]].concat()));
            }
        }
        // Two that need not be next to each other.
        for one in 0..last {
            for other in one + 2..last {
                found.push(Sequence(sequence.0.iter().enumerate().filter(|(at, _)| *at != one && *at != other).map(|(_, &call)| call).collect()));
            }
        }
        found.sort_by_key(|sequence| sequence.0.len());
        let mut known = HashSet::new();
        found.retain(|sequence| self.try_path(sequence).is_some() && known.insert(sequence.clone()));
        found.truncate(most);
        found
    }
}

/// A value that is not this one, and that no code prints.
const CHANGED: &str = "autoreview_changed";

impl Table {
    fn add(&mut self, number: usize, steps: &Steps, path: &[usize], changed: Option<usize>) {
        for (step, &state) in path.iter().enumerate() {
            let call = if step == 0 { "new" } else { steps.calls[self.sequences[number].0[step - 1]].as_str() };
            let mut seen = steps.seen[state].clone();
            if let Some(variable) = changed.filter(|_| step + 1 == path.len()) {
                seen[variable] = CHANGED.into();
            }
            self.text.push_str(&format!("{call} | {}\n", seen.join(" | ")));
            self.places.push((number, step));
        }
    }

    /// What became of each sequence, from what the loop wrote. Tested code can have
    /// written there too, so only a sequence of which each step ran in its order went
    /// well.
    pub fn results(&self, written: &str, stopped: &str) -> Vec<Went> {
        let mut went = vec![Went::NotRun; self.sequences.len()];
        let place = |line: Option<&str>| line?.parse::<usize>().ok().and_then(|line| self.places.get(line.checked_sub(1)?)).copied();
        // The step that runs, and that the ones before it went well.
        let mut runs: Option<(usize, usize)> = None;
        let well = |runs: Option<(usize, usize)>, went: &mut Vec<Went>| {
            if let Some((sequence, _)) = runs.filter(|&(sequence, step)| step == self.last_step(sequence)) {
                went[sequence] = Went::AsExpected;
            }
        };
        for line in written.lines() {
            let mut parts = line.splitn(3, ' ');
            match (parts.next(), place(parts.next())) {
                (Some("at"), Some((sequence, step))) => {
                    if step == 0 {
                        well(runs, &mut went);
                    }
                    let follows = step == 0 || runs == Some((sequence, step - 1));
                    runs = (follows && went[sequence] == Went::NotRun).then_some((sequence, step));
                }
                (Some("differs"), Some(at)) if runs == Some(at) => {
                    // The loop cuts it too, but the tested code can write here.
                    let got = parts.next().unwrap_or("").chars().take(MOST_SEEN);
                    went[at.0] = Went::Otherwise(at.1, got.map(|c| if c.is_control() { '?' } else { c }).collect());
                    runs = None;
                }
                (Some("end"), _) => {
                    well(runs, &mut went);
                    return went;
                }
                _ => {}
            }
        }
        if let Some((sequence, step)) = runs {
            went[sequence] = Went::Otherwise(step, stopped.to_string());
        }
        went
    }

    /// The last step of a sequence. The last check has an unknown call after its own.
    fn last_step(&self, sequence: usize) -> usize {
        let is_unknown_call = self.has_checks() && sequence + 1 == self.sequences.len();
        self.sequences[sequence].0.len() + usize::from(is_unknown_call)
    }

    fn has_checks(&self) -> bool {
        self.checks_from < self.sequences.len()
    }

    fn not_compared(&self, number: usize, observed: &[String]) -> String {
        format!("The test doesn't compare `{}`: it takes a wrong value there for what the code gives.", observed[number - self.checks_from])
    }

    /// Whether the test looks at what it is told, by the sequences that must fail.
    pub fn compares(&self, went: &[Went], observed: &[String]) -> Compares {
        let mut is_known = self.has_checks();
        for (number, went) in went.iter().enumerate().skip(self.checks_from) {
            let is_unknown_call = number + 1 == self.sequences.len();
            match went {
                // The wrong value came back from the test, so it doesn't look at the code.
                Went::Otherwise(_, got) if !is_unknown_call && got.contains(CHANGED) => return Compares::No(self.not_compared(number, observed)),
                Went::Otherwise(step, _) if *step == self.last_step(number) => {}
                // It ended before the wrong value, or before all of it.
                Went::Otherwise(..) | Went::NotRun => is_known = false,
                Went::AsExpected if is_unknown_call => return Compares::No(format!("The test takes the call `{UNKNOWN}`, which doesn't exist, without an error. It must throw, panic or raise for a call that it doesn't know.")),
                Went::AsExpected => return Compares::No(self.not_compared(number, observed)),
            }
        }
        if is_known { Compares::Yes } else { Compares::Unknown }
    }
}

/// Whether a test compares what is seen with what it is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compares {
    Yes,
    /// Why not.
    No(String),
    /// Some of the sequences that must fail didn't get to the place where they must.
    Unknown,
}

/// Numbers that look random and are the same each time.
struct Random(u64);

impl Random {
    fn below(&mut self, most: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 11) % most as u64) as usize
    }
}

#[cfg(test)]
mod tests;
