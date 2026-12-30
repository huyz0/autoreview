use super::super::tests::{go_env, judge, scripted, options};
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

fn explained(meant: bool) -> String {
    let location = serde_json::json!({"path": "queue.go", "line": 27, "snippet": "\tq.closed = true"});
    fenced(serde_json::json!({"meant": meant, "reason": "The author says so", "title": "A closed queue still gives items", "risk": "Put, Close, Take gives the item.", "location": location}))
}

fn wanted() -> Wanted {
    Wanted::read(serde_json::json!({"unit": "Queue", "file": "queue.go", "operations": ["Put", "Take", "Close"], "state": "the items", "orders": ["Put, Close, Take gives the item"], "wanted": true})).unwrap()
}

/// Runs a model of the queue whose `Close` is `closes` since the change, with these
/// answers, and for each of them. What came of it, and the prompts.
fn run_queue<const N: usize>(closes: &str, each: [&[String]; N]) -> Option<[(ModelRun, Vec<String>); N]> {
    let (_scratch, env) = go_env().filter(|_| steps::is_installed())?;
    std::fs::write(env.base.join("queue.go"), QUEUE).unwrap();
    std::fs::write(env.head.join("queue.go"), QUEUE.replace("\tq.items = nil\n", closes)).unwrap();
    let change = Change { diff: "+++ b/queue.go\n", diff_about: &|_, _| "the diff".into(), intent: Some("Simplify Close") };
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
    let Some([(run, prompts)]) = run_queue("", [&[draft(MODEL), explained(false), judge(true)]]) else { return };
    assert_eq!(run.result.outcome, ProbeOutcome::Caught, "{:?} {:?}", run.result, run.gaps);
    assert!(prompts[0].contains("The unit: Queue, in `queue.go`. Its operations: Put, Take, Close.") && prompts[0].contains("- Put, Close, Take gives the item"));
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
    let runs = run_queue("", [&[draft(MODEL), explained(true)], &[draft(MODEL), explained(false), judge(false)]]);
    for (run, _) in runs.into_iter().flatten() {
        assert_eq!(run.result.outcome, ProbeOutcome::Dismissed, "{:?}", run.result);
        assert!(run.findings.is_empty() && run.gaps.is_empty(), "{:?}", run.gaps);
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
    let answers: [&[String]; 3] = [&[draft(&wrong), draft(MODEL), explained(false), judge(true)], std::slice::from_ref(&skip), &[draft(&wrong), skip.clone()]];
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
fn what_is_no_unit_counts_as_none() {
    for value in ["null", "false", "\"none\"", "{}", "{\"unit\": \" \"}", "{\"unit\": \"A\", \"operations\": \"all\"}", "{\"unit\": \"A\", \"wanted\": false}", "{\"state\": \"none\", \"wanted\": true}"] {
        assert!(Wanted::read(serde_json::from_str(value).unwrap()).is_none(), "{value}");
    }
    assert_eq!(Wanted::read(serde_json::json!({"unit": "A"})).unwrap().unit, "A");
}

#[test]
fn the_driver_has_the_language_of_most_changed_code() {
    let of = |files: &[(&str, u32)]| {
        let files: Vec<_> = files.iter().map(|&(path, additions)| FileChange { path: path.into(), old_path: None, additions, deletions: 0 }).collect();
        language_of(&files)
    };
    assert_eq!(of(&[("src/map.rs", 1)]), Some(TestLanguage::Rust));
    assert_eq!(of(&[("a.go", 3), ("b.py", 2), ("c.py", 2)]), Some(TestLanguage::Python));
    assert_eq!(of(&[("a.go", 3), ("a_test.go", 50), ("README.md", 90), ("A.java", 80)]), Some(TestLanguage::Go));
    assert_eq!(of(&[("a_test.go", 50), ("README.md", 90)]), None);
    assert_eq!(of(&[("a.go", 0)]), None);
}
