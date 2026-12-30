use crate::execution::probe::tests::*;
use super::*;

const QUEUE: &str = "package demo\n\ntype Queue struct {\n\titems  []int\n\tclosed bool\n}\n\nfunc (q *Queue) Put(id int) bool {\n\tif q.closed {\n\t\treturn false\n\t}\n\tq.items = append(q.items, id)\n\treturn true\n}\n\nfunc (q *Queue) Take() int {\n\tif len(q.items) == 0 {\n\t\treturn 0\n\t}\n\tid := q.items[0]\n\tq.items = q.items[1:]\n\treturn id\n}\n\nfunc (q *Queue) Close() {\n\tq.closed = true\n\tq.items = nil\n}\n";
const MODEL: &str = "model \"Queue\"\n\ntype Result = nothing | gave(id: 1..2) | refused | accepted\n\nvar items: list of 1..2 max 2 = []\nvar closed: bool = false\nvar result: Result = nothing\n\naction put(id: 1..2):\n    when len(items) < 2\n    if closed:\n        result = refused\n    else:\n        items = append(items, id)\n        result = accepted\n\naction take:\n    if len(items) == 0:\n        result = nothing\n    else:\n        result = gave(id: items[0])\n        items = rest(items)\n\naction close:\n    closed = true\n    items = []\n    result = nothing\n\nexpect \"a closed queue is empty\": always (closed implies len(items) == 0)\n";
const DRIVER: &str = "package demo\n\nimport (\n\t\"fmt\"\n\t\"strings\"\n\t\"testing\"\n)\n\ntype autoreviewUnit struct {\n\tqueue  Queue\n\tresult string\n}\n\nfunc autoreviewNew(t *testing.T) *autoreviewUnit { return &autoreviewUnit{result: \"nothing\"} }\n\nfunc autoreviewStep(unit *autoreviewUnit, name string, args []string) {\n\tswitch name {\n\tcase \"put\":\n\t\tunit.result = \"refused\"\n\t\tif unit.queue.Put(int(args[0][0] - '0')) {\n\t\t\tunit.result = \"accepted\"\n\t\t}\n\tcase \"take\":\n\t\tunit.result = \"nothing\"\n\t\tif id := unit.queue.Take(); id != 0 {\n\t\t\tunit.result = fmt.Sprintf(\"gave(%d)\", id)\n\t\t}\n\tcase \"close\":\n\t\tunit.queue.Close()\n\t\tunit.result = \"nothing\"\n\tdefault:\n\t\tpanic(\"unknown call \" + name)\n\t}\n}\n\nfunc autoreviewSee(unit *autoreviewUnit) []any { return []any{unit.result} }\n\nfunc TestAutoreviewReproQueue(t *testing.T) {\n\tAUTOREVIEW_LOOP\n}\n";

fn fenced(value: serde_json::Value) -> String {
    format!("```json\n{value}\n```")
}

fn draft(model: &str) -> String {
    fenced(serde_json::json!({
        "intent": "Close closes the queue.", "sources": {"close": "queue.go"}, "model": model, "suspects": ["put 1, close, take"], "observe": ["result"],
        "file": "queue_steps_test.go", "mode": "create", "name": "TestAutoreviewReproQueue", "code": DRIVER,
    }))
}

/// What is said of a difference. The quote is for one that is meant.
fn explained(verdict: &str, source: &str, quote: &str) -> String {
    let location = serde_json::json!({"path": "queue.go", "line": 27, "snippet": "\tq.closed = true"});
    fenced(serde_json::json!({
        "verdict": verdict, "reason": "The author says so", "source": source, "quote": quote,
        "title": "A closed queue still gives items", "risk": "Put, Close, Take gives the item.", "location": location,
    }))
}

fn bug() -> String {
    explained("bug", "", "")
}

fn wanted() -> Wanted {
    Wanted::read(serde_json::json!({"name": "Queue", "file": "queue.go", "setters": ["Put", "Take", "Close"], "state": "items, closed", "touched": "Close and the items",
        "orders": [{"calls": ["Put", "Close", "Take"], "wrong": "gives the item"}], "existed": true, "alone": true})).unwrap().unwrap()
}

/// Runs a model of the queue whose `Close` is `closes` since the change, with these
/// answers, and for each of them. What came of it, and the prompts.
fn run_queue<const N: usize>(closes: &str, each: [&[String]; N]) -> Option<[(ModelRun, Vec<String>); N]> {
    let (_scratch, env) = go_env().filter(|_| steps::is_installed())?;
    std::fs::write(env.base.join("queue.go"), QUEUE).unwrap();
    std::fs::write(env.head.join("queue.go"), QUEUE.replace("\tq.items = nil\n", closes)).unwrap();
    let change = Change { diff: "+++ b/queue.go\n", files: &[changed("queue.go")], diff_about: &|_, _| "the diff".into(), intent: Some("Simplify Close\n\nItems stay in a queue\nthat is closed.") };
    Some(each.map(|answers| {
        let backend = scripted(answers);
        // The file of the unit counts, and not what most of the change is in.
        let run = run_model(&backend, &env, &change, &wanted(), TestLanguage::Python, &options());
        assert!(!env.head.join("queue_steps_test.go").exists());
        let prompts = backend.prompts.lock().unwrap().clone();
        (run, prompts)
    }))
}

#[test]
fn an_order_of_calls_that_only_the_change_gets_wrong_becomes_a_finding() {
    let Some([(run, prompts)]) = run_queue("", [&[draft(MODEL), bug(), judge(true)]]) else { return };
    assert_eq!(run.result.outcome, ProbeOutcome::Caught, "{:?} {:?}", run.result, run.gaps);
    assert!(prompts[0].contains("The unit: Queue, in `queue.go`.\n") && prompts[0].contains("The calls that change that: Put, Take, Close") && prompts[0].contains("- Put, Close, Take: gives the item"));
    assert!(prompts[1].contains("`new, put 1, close, take`") || prompts[1].contains("`new, put 2, close, take`"), "the shortest: {}", prompts[1]);
    let [finding] = run.findings.as_slice() else { panic!("{:?}", run.findings) };
    assert_eq!((finding.location.path.as_str(), finding.location.range.start_line), ("queue.go", 27));
    assert!(finding.message.contains("and `nothing` before the change") && finding.message.contains("model \"Queue\""), "{}", finding.message);
    let reproduction: Reproduction = serde_json::from_value(finding.meta.as_ref().unwrap()[META_KEY].clone()).unwrap();
    let test = reproduction.test.unwrap();
    assert!(!test.code.contains(LOOP_MARKER) && test.code.contains("close"), "{}", test.code);
}

#[test]
fn a_difference_that_is_meant_or_no_bug_is_dismissed() {
    let meant = |source: &str, quote: &str| explained("meant", source, quote);
    let runs = run_queue(
        "\t// Take gives what is\n\t// left after Close.\n",
        [
            &[draft(MODEL), meant("author", "items stay in a queue that is closed")],
            &[draft(MODEL), meant("queue.go:28", "Take gives what is left after Close."), judge(false)],
            &[draft(MODEL), bug(), judge(false)],
            &[draft(MODEL), explained("misuse", "", ""), judge(false)],
            // Nobody wrote that, or what is written says nothing.
            &[draft(MODEL), meant("author", "This is more consistent now"), judge(false)],
            &[draft(MODEL), meant("queue.go", "q.closed = true"), judge(false)],
        ],
    );
    for (number, (run, prompts)) in runs.into_iter().flatten().enumerate() {
        assert_eq!(run.result.outcome, ProbeOutcome::Dismissed, "{:?}", run.result);
        assert!(run.findings.is_empty() && run.gaps.is_empty(), "{:?}", run.gaps);
        assert_eq!(prompts.len(), if number == 0 { 2 } else { 3 }, "{number}: the judge is asked if nobody wrote that it is meant");
        let opinion = ["", "It quotes `queue.go`: \"Take gives", "", "does what no caller may do: The author says so", "without a proof, that", "without a proof, that"][number];
        assert!(prompts.last().unwrap().contains(opinion), "{number}");
        assert_eq!(prompts.last().unwrap().contains("On this test it says"), number == 1 || number > 2, "{number}");
    }
}

#[test]
fn a_change_that_keeps_every_order_passes() {
    let Some([(run, _)]) = run_queue("\tq.items = q.items[:0]\n", [&[draft(MODEL)]]) else { return };
    assert_eq!(run.result.outcome, ProbeOutcome::Passed, "{:?}", run.result);
}

/// Its writer sees what the old code does, and may correct the model or give up.
#[test]
fn a_model_that_the_old_code_does_not_follow_is_corrected() {
    let wrong = MODEL.replace("result = gave(id: items[0])", "result = gave(id: last(items))");
    let skip = fenced(serde_json::json!({"skip": true, "reason": "it needs a network"}));
    let answers: [&[String]; 3] = [&[draft(&wrong), draft(MODEL), bug(), judge(true)], std::slice::from_ref(&skip), &[draft(&wrong), skip.clone()]];
    let Some([(run, prompts), skipped @ ..]) = run_queue("", answers) else { return };
    assert_eq!(run.result.outcome, ProbeOutcome::Caught, "{:?}", run.result);
    assert!(prompts[1].contains("doesn't do what the model says"), "{}", prompts[1]);
    assert!(prompts[2].contains("last(items)"), "the first version is shown");
    for (run, _) in skipped {
        assert_eq!((run.result.outcome, run.result.reason.as_str()), (ProbeOutcome::Dismissed, "no model: it needs a network"));
        assert!(run.gaps.is_empty());
    }
}

#[test]
fn a_model_that_cannot_be_written_is_a_gap() {
    let Some([(run, _)]) = run_queue("", [&["I can't.".into()]]) else { return };
    assert_eq!((run.result.outcome, run.gaps.len()), (ProbeOutcome::Inconclusive, 1), "{:?}", run.gaps);
}

#[test]
fn a_model_is_wanted_only_if_orders_of_calls_matter() {
    let order = |calls: &[&str]| serde_json::json!({"calls": calls, "wrong": "c"});
    let good = serde_json::json!({"name": "A", "touched": "the items", "setters": ["a", "b"], "orders": [order(&["a", "b"])], "existed": true, "alone": true});
    assert_eq!(Wanted::read(good.clone()).unwrap().unwrap().reason(), "the items; a, b: c");
    let with = |key: &str, value: serde_json::Value| {
        let mut other = good.clone();
        other[key] = value;
        other
    };
    let mut others = vec![serde_json::json!({}), with("existed", false.into()), with("alone", false.into()), with("alone", serde_json::Value::Null)];
    others.extend([with("name", " ".into()), with("touched", "None.".into()), with("touched", serde_json::Value::Null)]);
    others.extend([with("setters", vec!["a"].into()), with("setters", vec!["a", " a"].into()), with("setters", vec!["a", "none"].into())]);
    others.extend([with("orders", serde_json::json!([])), with("orders", vec![order(&["a"]), order(&["b"])].into())]);
    for value in others {
        assert!(Wanted::read(value.clone()).unwrap().is_none(), "{value}");
    }
    assert!(Wanted::read(with("file", serde_json::Value::Null)).unwrap().is_some());
    for value in [serde_json::Value::Null, false.into(), "none".into(), with("orders", vec!["a, b"].into())] {
        assert!(Wanted::read(value.clone()).is_err(), "{value}");
    }
}

#[test]
fn a_quote_is_looked_up_in_what_the_change_leaves() {
    let Some((scratch, env)) = go_env() else { return };
    std::fs::write(env.head.join("a.py"), "# - Items are kept\n# They are excluded\n# from the hash.\nx = 1\n").unwrap();
    std::fs::write(env.head.join("README.md"), "The queue is *always* sorted.\n").unwrap();
    std::fs::write(scratch.path().join("outside.txt"), "root of the computer\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(scratch.path().join("outside.txt"), env.head.join("link.txt")).unwrap();
    let backend = scripted(&[]);
    let options = options();
    let session = Session { backend: &backend, env: &env, options: &options, usage: Usage::default(), created: HashMap::new(), any_test: HashMap::new(), gaps: Vec::new() };
    let files = [changed("a.py"), changed("gone.py"), changed("../outside.txt")];
    let change = Change { diff: "       - # The order\n       - # always counts.\n", files: &files, diff_about: &|_, _| String::new(), intent: Some("Drop the order\n\nNobody needs it.") };
    let find = |source: &str, quote: &str| session.find_quote(&change, source, quote);
    let in_code = || Quoted::InCode("a.py".into());
    assert_eq!((find("diff", "They are excluded from the hash"), find("a.py:1", "Items are kept. They")), (in_code(), in_code()));
    assert_eq!((find("author", "the order nobody needs it"), find("README.md:1", "the queue is always sorted")), (Quoted::Stated, Quoted::Stated));
    let others = [
        ("diff", "The queue is always sorted", "that file is not named and not changed"),
        ("diff", "The order always counts", "the change takes that out"),
        ("a.py", "They are included in the hash", "wrong"),
        ("a.py", "from the hash", "too short"),
        ("a.py", "from the hash.\nx = 1", "code"),
        ("link.txt", "root of the computer", "a link"),
        ("../outside.txt", "root of the computer", "outside"),
    ];
    for (source, quote, why) in others {
        assert_eq!(find(source, quote), Quoted::Nowhere, "{why}");
    }
}

/// The judge decides, and a file that is there already is for the writer to correct.
#[test]
fn an_answer_that_lacks_something_is_still_used() {
    let bare = fenced(serde_json::json!({"verdict": "meant"}));
    let there = draft(MODEL).replace("queue_steps_test.go", "queue.go");
    let Some([(run, prompts)]) = run_queue("", [&[there, draft(MODEL), bare, judge(true)]]) else { return };
    assert_eq!(run.result.outcome, ProbeOutcome::Inconclusive, "{:?}", run.result);
    assert!(prompts[1].contains("queue.go"), "{}", prompts[1]);
    assert!(run.gaps[0].contains("which line"), "{:?}", run.gaps);
}

const PYTHON_QUEUE: &str = "import time\n\nclass Queue:\n    def __init__(self):\n        self.items, self.closed = [], False\n    def put(self, id):\n        if self.closed: return False\n        self.items.append(id)\n        return True\n    def take(self):\n        return self.items.pop(0) if self.items else 0\n    def close(self):\n        self.closed, self.items = True, []\n";
const PYTHON_DRIVER: &str = "import os\nimport mod\n\ndef test_queue():\n    def autoreview_new():\n        return {'queue': mod.Queue(), 'result': 'nothing'}\n    def autoreview_step(unit, name, args):\n        if name == 'put': unit['result'] = 'accepted' if unit['queue'].put(int(args[0])) else 'refused'\n        elif name == 'take':\n            id = unit['queue'].take()\n            unit['result'] = f'gave({id})' if id else 'nothing'\n        elif name == 'close':\n            unit['queue'].close()\n            unit['result'] = 'nothing'\n        else: raise LookupError(name)\n    def autoreview_see(unit):\n        return [unit['result']]\n    AUTOREVIEW_LOOP\n";

fn python_draft(model: &str, driver: &str) -> String {
    fenced(serde_json::json!({
        "skip": null, "reason": null, "intent": "Close closes the queue.", "model": model, "observe": ["result"],
        "file": "test_queue.py", "mode": "create", "name": "test_queue", "code": driver,
    }))
}

/// Runs a model of the queue of Python for a change of its texts. `None` without
/// pytest or Qedo.
#[cfg(unix)]
fn run_python(old: &[(&str, &str)], new: &[(&str, &str)], options: &ProbeOptions<'_>, answers: &[String]) -> Option<(ModelRun, Vec<String>)> {
    use crate::execution::any_test::tests::{python_env, write};

    let (_scratch, mut env) = python_env().filter(|_| steps::is_installed())?;
    env.config.run_timeout_sec = 6;
    let with = |changes: &[(&str, &str)]| {
        changes.iter().fold(PYTHON_QUEUE.to_string(), |code, (from, to)| {
            assert!(code.contains(from), "{from}");
            code.replace(from, to)
        })
    };
    write(&env, &[Side::Base], "mod.py", &with(old));
    write(&env, &[Side::Head], "mod.py", &with(&[old, new].concat()));
    let backend = scripted(answers);
    let change = Change { diff: "+++ b/mod.py\n", files: &[changed("mod.py")], diff_about: &|_, _| "the diff".into(), intent: Some("Taking from an empty queue gives two.") };
    let wanted = Wanted { file: "mod.py".into(), ..wanted() };
    let run = run_model(&backend, &env, &change, &wanted, TestLanguage::Go, options);
    let prompts = backend.prompts.lock().unwrap().clone();
    Some((run, prompts))
}

const KEEPS: (&str, &str) = ("self.closed, self.items = True, []", "self.closed = True");

#[cfg(unix)]
#[test]
fn a_driver_that_makes_no_calls_is_corrected() {
    let good = python_draft(MODEL, PYTHON_DRIVER);
    for (from, to, said) in [("return {'queue'", "raise OSError('no config')\n        return {'queue'", "already a new unit isn't as the model says"), ("id = unit['queue'].take()", "os._exit(1)", "ends the whole test process")] {
        let bad = python_draft(MODEL, &PYTHON_DRIVER.replace(from, to));
        let Some((run, prompts)) = run_python(&[], &[KEEPS], &options(), &[bad.clone(), good.clone(), bug(), judge(true)]) else { return };
        assert_eq!(run.result.outcome, ProbeOutcome::Caught, "{:?} {:?}", run.result, run.gaps);
        assert!(prompts[1].contains(said), "{}", prompts[1]);
        let (run, _) = run_python(&[], &[KEEPS], &options(), &vec![bad; 5]).unwrap();
        assert_eq!(run.result.outcome, ProbeOutcome::Inconclusive, "{:?}", run.result);
    }
}

/// Also if both are seen after the same call.
#[cfg(unix)]
#[test]
fn a_difference_that_is_meant_hides_no_other() {
    let two = ("self.items.pop(0) if self.items else 0", "self.items.pop(0) if self.items else 2");
    let meant = explained("meant", "author", "Taking from an empty queue gives two");
    let one = PYTHON_DRIVER.replace("int(args[0])", "1");
    let model = MODEL.replace("put(id: 1..2)", "put(id: 1..1)");
    let answers = [python_draft(&model, &one), meant.clone(), bug(), judge(true)];
    let Some((run, prompts)) = run_python(&[], &[KEEPS, two], &options(), &answers) else { return };
    assert_eq!(run.result.outcome, ProbeOutcome::Caught, "{:?} {:?}", run.result, run.gaps);
    assert!(prompts[1].contains("`new, take`") && prompts[2].contains("`new, put 1, close, take`"), "{}", prompts[2]);
}

#[cfg(unix)]
#[test]
fn a_check_that_the_change_loses_is_seen() {
    let raises = ("if self.closed: return False", "if self.closed: raise ValueError('closed')");
    let answers = [python_draft(MODEL, PYTHON_DRIVER), python_draft(MODEL, PYTHON_DRIVER), bug(), judge(true)];
    let Some((run, prompts)) = run_python(&[raises], &[("if self.closed: raise ValueError('closed')", "pass")], &options(), &answers) else { return };
    assert_eq!(run.result.outcome, ProbeOutcome::Caught, "{:?} {:?}", run.result, run.gaps);
    assert!(prompts[2].contains("raised ValueError: closed"), "{}", prompts[2]);
    assert!(run.findings[0].message.contains("`raised ValueError: closed` before the change"), "{}", run.findings[0].message);
}

#[cfg(unix)]
#[test]
fn code_that_got_slow_or_hangs_is_run_with_fewer_calls() {
    let slow = ("        return self.items.pop(0)", "        time.sleep(0.004)\n        return self.items.pop(0)");
    let Some((run, _)) = run_python(&[], &[KEEPS, slow], &options(), &[python_draft(MODEL, PYTHON_DRIVER), bug(), judge(true)]) else { return };
    assert_eq!(run.result.outcome, ProbeOutcome::Caught, "{:?} {:?}", run.result, run.gaps);
    // What comes after a call without an end isn't known.
    let hangs = ("        self.closed, self.items = True, []", "        while self.items: time.sleep(0.1)\n        self.closed = True");
    let skip = fenced(serde_json::json!({"skip": true}));
    let (run, prompts) = run_python(&[], &[hangs], &options(), &[python_draft(MODEL, PYTHON_DRIVER), bug(), skip]).unwrap();
    assert!(prompts[1].contains(HANGS), "{}", prompts[1]);
    assert_eq!(run.result.outcome, ProbeOutcome::Inconclusive, "{:?}", run.result);
    assert!(run.gaps.iter().any(|gap| gap.contains("didn't run on the changed code")), "{:?}", run.gaps);
}

#[cfg(unix)]
#[test]
fn an_answer_with_a_slip_is_asked_for_again() {
    let place = fenced(serde_json::json!({"path": "mod.py", "line": 13, "snippet": "        self.closed = True"}));
    let slip = |answer: String| answer.replacen('{', "{,", 1);
    let answers = [slip(python_draft(MODEL, PYTHON_DRIVER)), python_draft(MODEL, PYTHON_DRIVER), slip(bug()), "I can't.".into(), place, judge(false)];
    let Some((run, prompts)) = run_python(&[], &[KEEPS], &options(), &answers) else { return };
    assert!(prompts[1].contains("can't be read") && prompts[3].contains("can't be read"), "{}", prompts[1]);
    // The second slip loses only the opinion on the difference, so the judge decides alone.
    assert_eq!((run.result.outcome, prompts.len()), (ProbeOutcome::Dismissed, 6), "{:?} {:?}", run.result, run.gaps);
}

/// A model that is begun is not gone on with, and the review says so.
#[cfg(unix)]
#[test]
fn a_model_ends_with_the_budget() {
    let wrong = MODEL.replace("result = gave(id: items[0])", "result = gave(id: last(items))");
    let spent = ProbeOptions { is_spent: &|_| true, ..options() };
    let Some((run, prompts)) = run_python(&[], &[KEEPS], &spent, &[python_draft(&wrong, PYTHON_DRIVER)]) else { return };
    assert_eq!((run.result.outcome, prompts.len()), (ProbeOutcome::Inconclusive, 1));
    assert!(run.gaps[0].contains("the budget is used up"), "{:?}", run.gaps);
    // The first difference is still looked at.
    let two = ("else 0", "else 2");
    let meant = explained("meant", "author", "Taking from an empty queue gives two");
    let (run, prompts) = run_python(&[], &[KEEPS, two], &spent, &[python_draft(MODEL, PYTHON_DRIVER), meant]).unwrap();
    assert_eq!((run.result.outcome, prompts.len()), (ProbeOutcome::Dismissed, 2), "{:?}", run.gaps);
    assert!(run.gaps.iter().any(|gap| gap.contains("1 more differences") && gap.contains("the budget is used up")), "{:?}", run.gaps);
}

/// Seen only while other objects are there.
#[cfg(unix)]
#[test]
fn a_difference_that_a_test_alone_does_not_show_is_a_gap() {
    let shared = ("    def __init__(self):\n        self.items, self.closed = [], False", "    items = []\n    def __init__(self):\n        self.closed = False");
    let clears = ("self.closed, self.items = True, []", "self.closed = True; self.items.clear()");
    let mut answers = vec![python_draft(MODEL, PYTHON_DRIVER)];
    answers.extend(vec![bug(); MOST_KINDS]);
    let Some((run, _)) = run_python(&[], &[shared, clears], &options(), &answers) else { return };
    assert_eq!(run.result.outcome, ProbeOutcome::Inconclusive, "{:?}", run.result);
    assert!(run.gaps.iter().any(|gap| gap.contains("wasn't settled") && gap.contains("other objects")), "{:?}", run.gaps);
}

#[cfg(unix)]
#[test]
fn calls_after_a_difference_that_is_meant_are_a_gap() {
    let put = ("        return True", "        return 0");
    let meant = explained("meant", "author", "Taking from an empty queue gives two");
    let mut answers = vec![python_draft(MODEL, PYTHON_DRIVER)];
    answers.extend(vec![meant; MOST_KINDS]);
    let Some((run, _)) = run_python(&[], &[put, KEEPS], &options(), &answers) else { return };
    assert_eq!(run.result.outcome, ProbeOutcome::Dismissed, "{:?}", run.result);
    assert!(run.gaps.iter().any(|gap| gap.contains("ended early, at a first difference")), "{:?}", run.gaps);
}

#[cfg(unix)]
#[test]
fn only_a_few_kinds_of_differences_are_looked_at() {
    let changes = [
        ("return self.items.pop(0) if self.items else 0", "return self.items.pop(0) + 1 if self.items else 2"),
        ("if self.closed: return False", "if self.closed or self.items: return False"),
        ("self.closed, self.items = True, []", "raise ValueError('no')"),
    ];
    let mut answers = vec![python_draft(MODEL, PYTHON_DRIVER)];
    answers.extend(vec![explained("meant", "author", "Taking from an empty queue gives two"); MOST_KINDS]);
    let Some((run, prompts)) = run_python(&[], &changes, &options(), &answers) else { return };
    assert_eq!((run.result.outcome, prompts.len()), (ProbeOutcome::Dismissed, 1 + MOST_KINDS), "{:?}", run.result);
    assert!(run.gaps.iter().any(|gap| gap.contains("were not looked at: there were too many")), "{:?}", run.gaps);
}

/// One with another call and another value, which is the same without that call.
#[cfg(unix)]
#[test]
fn a_difference_that_was_dismissed_is_not_asked_about_again() {
    let more = ("return self.items.pop(0) if self.items else 0", "return self.items.pop(0) + 1 if self.items else 0");
    let model = MODEL.replace("action close:", "action peek:\n    result = nothing\n\naction close:");
    let driver = PYTHON_DRIVER.replace("        elif name == 'close':", "        elif name == 'peek': unit['result'] = 'nothing'\n        elif name == 'close':");
    let answers = [python_draft(&model, &driver), bug(), judge(false), bug(), judge(true)];
    let Some((run, prompts)) = run_python(&[], &[more], &options(), &answers) else { return };
    assert_eq!((run.result.outcome, prompts.len()), (ProbeOutcome::Dismissed, 3), "{:?} {:?}", run.result, run.gaps);
}

/// Where the old code disagrees with the model in most sequences, little is compared.
#[cfg(unix)]
#[test]
fn a_model_that_is_mostly_wrong_shows_little() {
    let wrong = MODEL.replace("result = accepted", "result = refused");
    let answers = [python_draft(&wrong, PYTHON_DRIVER), python_draft(&wrong, PYTHON_DRIVER)];
    let Some((run, _)) = run_python(&[], &[("import time", "import time # x")], &options(), &answers) else { return };
    assert_eq!(run.result.outcome, ProbeOutcome::Inconclusive, "{:?}", run.result);
    assert!(run.gaps.iter().any(|gap| gap.contains("went otherwise than the model in")), "{:?} {:?}", run.result, run.gaps);
}

#[test]
fn a_difference_is_like_one_with_the_same_values_or_calls() {
    let observed = ["result".to_string()];
    let steps = steps::read_model(MODEL, &observed, &autoreview_schema::ExecutionConfig::default());
    let Ok(steps) = steps else { return };
    let seen = |calls: &str, before: &str, after: &str| {
        let sequence = Sequence(calls.split(", ").filter(|call| !call.is_empty()).fold(Vec::new(), |mut done, call| {
            let next = (0..1000).find(|&step| steps.in_words(&Sequence([done.clone(), vec![step]].concat())).ends_with(call));
            done.push(next.unwrap());
            done
        }));
        Difference { sequence, before: before.into(), after: after.into(), is_by_model: true }
    };
    let all = [seen("put 1", "accepted", "refused"), seen("put 2", "accepted", "nothing"), seen("put 1, put 1", "accepted", "refused"), seen("put 1, take", "a", "b"), seen("take", "a", "c")];
    let kinds: Vec<_> = by_kind(&steps, &all).into_iter().map(|found| found.after.as_str()).collect();
    assert_eq!(kinds, ["refused", "b", "c"]);
}
