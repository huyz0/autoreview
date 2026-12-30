use super::super::tests::{changed, go_env, judge, scripted, options};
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
        "orders": [{"calls": ["Put", "Close", "Take"], "wrong": "gives the item"}], "existed": true, "alone": true})).unwrap()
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
            &[draft(MODEL), meant("queue.go:28", "Take gives what is left after Close.")],
            &[draft(MODEL), explained("misuse", "", "")],
            &[draft(MODEL), bug(), judge(false)],
            // Nobody wrote that, or what is written says nothing.
            &[draft(MODEL), meant("author", "This is more consistent"), judge(false)],
            &[draft(MODEL), meant("queue.go", "closed"), judge(false)],
            &[draft(MODEL), meant("/etc/passwd", "root x 0 0 root"), judge(false)],
        ],
    );
    for (number, (run, prompts)) in runs.into_iter().flatten().enumerate() {
        assert_eq!(run.result.outcome, ProbeOutcome::Dismissed, "{:?}", run.result);
        assert!(run.findings.is_empty() && run.gaps.is_empty(), "{:?}", run.gaps);
        assert_eq!(prompts.len(), if number < 3 { 2 } else { 3 }, "{number}: the judge is asked if nobody wrote that it is meant");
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
    assert_eq!(Wanted::read(good.clone()).unwrap().reason(), "the items; a, b: c");
    let with = |key: &str, value: serde_json::Value| {
        let mut other = good.clone();
        other[key] = value;
        other
    };
    let mut others = vec![serde_json::Value::Null, false.into(), "none".into(), serde_json::json!({}), with("existed", false.into()), with("alone", false.into())];
    others.extend([with("name", " ".into()), with("touched", "None.".into()), with("touched", serde_json::Value::Null)]);
    others.extend([with("setters", vec!["a"].into()), with("setters", vec!["a", " a"].into()), with("setters", vec!["a", "none"].into())]);
    others.extend([with("orders", serde_json::json!([])), with("orders", vec![order(&["a"]), order(&["b"])].into()), with("orders", vec!["a, b"].into())]);
    for value in others {
        assert!(Wanted::read(value.clone()).is_none(), "{value}");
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
    let is_written = |source: &str, quote: &str| session.is_written(&change, source, quote);
    assert!(is_written("diff", "They are excluded from the hash") && is_written("a.py:1", "Items are kept"));
    assert!(is_written("author", "nobody needs it") && is_written("README.md:1", "the queue is always sorted"));
    assert!(!is_written("diff", "The queue is always sorted"), "that file is not named and not changed");
    assert!(!is_written("diff", "The order always counts"), "the change takes that out");
    assert!(!is_written("a.py", "They are included") && !is_written("a.py", "x = 1"));
    assert!(!is_written("link.txt", "root of the computer") && !is_written("../outside.txt", "root of the computer"));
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
