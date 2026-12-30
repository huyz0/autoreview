use super::*;
use crate::execution::TestLanguage;

/// A counter up to two that says what it did.
fn counter() -> Steps {
    let state = |n: i32, last: &str| serde_json::json!({"n": n, "last": last});
    let step = |name: &str, n: i32, last: &str| serde_json::json!({"step": name, "state": state(n, last)});
    let add = |by: i32, n: i32, last: &str| serde_json::json!({"step": "add", "args": {"by": by}, "state": state(n, last)});
    let first = serde_json::json!({"init": true, "state": state(0, "nothing")});
    let mut tests = Vec::new();
    // Every call in every state, each in a test of its own that goes there first.
    let paths = [
        vec![],
        vec![add(1, 1, "added")],
        vec![add(2, 2, "added")],
        vec![step("reset", 0, "reset")],
        vec![add(2, 2, "added"), add(1, 2, "full")],
        vec![add(1, 1, "added"), add(2, 1, "full")],
    ];
    for path in paths {
        let n = path.last().map_or(0, |step| step["state"]["n"].as_i64().unwrap() as i32);
        let calls = [1, 2].map(|by| if n + by <= 2 { add(by, n + by, "added") } else { add(by, n, "full") });
        for call in calls.into_iter().chain([step("reset", 0, "reset")]) {
            let steps = [vec![first.clone()], path.clone(), vec![call]].concat();
            tests.push(serde_json::json!({ "steps": steps }));
        }
    }
    let generated = serde_json::json!({
        "types": {"n": "int", "last": {"variant": {"nothing": {}, "added": {}, "full": {}, "reset": {}}}},
        "tests": tests,
    });
    Steps::new(serde_json::from_value(generated).unwrap(), &["n".into(), "last".into()]).unwrap()
}

#[test]
fn sequences_take_every_step_and_are_the_same_each_time() {
    let steps = counter();
    let sequences = steps.sequences(vec![], 1000);
    assert_eq!(sequences, steps.sequences(vec![], 1000));
    assert_eq!(steps.covered(&sequences), (steps.states() * 3, steps.states() * 3));
    let table = steps.table(sequences, true);
    let lines = table.text.lines().count();
    assert!((800..=1010).contains(&lines), "{lines}");
    assert_eq!(table.places.len(), lines);
    // All orders of a length come first.
    assert_eq!(table.sequences[0].0.len(), 3);
    assert_eq!(table.sequences.iter().filter(|sequence| sequence.0.len() == 3).count(), 27);
}

#[test]
fn a_table_that_is_small_has_the_new_unit_and_each_call() {
    let steps = counter();
    let add = steps.calls.iter().position(|call| call == "add 1").unwrap();
    let table = steps.table(vec![Sequence(vec![add, add, add])], false);
    assert_eq!(table.text, "new | 0 | nothing\nadd 1 | 1 | added\nadd 1 | 2 | added\nadd 1 | 2 | full\n");
    assert_eq!(steps.in_words(&table.sequences[0]), "add 1, add 1, add 1");
}

const PYTHON: &str = "
def test_it():
    def autoreview_new():
        return {'n': 0, 'last': 'nothing'}
    def autoreview_step(unit, name, args):
        if name == 'add':
            if unit['n'] + int(args[0]) > 2:
                unit['last'] = 'full'
            else:
                unit['n'] += int(args[0])
                unit['last'] = 'added'
        elif name == 'reset':
            unit['n'], unit['last'] = 0, 'reset'
        else:
            raise LookupError(name)
    def autoreview_see(unit):
        return [unit['n'], unit['last']]
    AUTOREVIEW_LOOP

test_it()
";

const GO: &str = "package main

import (
\t\"fmt\"
\t\"strconv\"
\t\"strings\"
\t\"testing\"
)

type unit struct {
\tn    int
\tlast string
}

func autoreviewNew(t *testing.T) *unit { return &unit{0, \"nothing\"} }

func autoreviewStep(u *unit, name string, args []string) {
\tswitch name {
\tcase \"add\":
\t\tby, _ := strconv.Atoi(args[0])
\t\tif u.n+by > 2 {
\t\t\tu.last = \"full\"
\t\t} else {
\t\t\tu.n, u.last = u.n+by, \"added\"
\t\t}
\tcase \"reset\":
\t\tu.n, u.last = 0, \"reset\"
\tdefault:
\t\tpanic(name)
\t}
}

func autoreviewSee(u *unit) []any { return []any{u.n, u.last} }

func TestIt(t *testing.T) {
\tAUTOREVIEW_LOOP
}
";

const RUST: &str = r#"
struct Unit { n: u32, last: String }
fn autoreview_new() -> Unit { Unit { n: 0, last: "nothing".into() } }
fn autoreview_step(unit: &mut Unit, name: &str, args: &[&str]) {
    match name {
        "add" => {
            let by: u32 = args[0].parse().unwrap();
            if unit.n + by > 2 { unit.last = "full".into(); } else { unit.n += by; unit.last = "added".into(); }
        }
        "reset" => { unit.n = 0; unit.last = "reset".into(); }
        _ => panic!("unknown call {}", name),
    }
}
fn autoreview_see(unit: &mut Unit) -> Vec<String> { vec![unit.n.to_string(), unit.last.clone()] }
fn main() {
    AUTOREVIEW_LOOP
}
"#;

const JAVASCRIPT: &str = "
const test = async () => {
  const autoreviewNew = () => ({ n: 0, last: 'nothing' })
  const autoreviewStep = async (unit, name, args) => {
    if (name === 'add') {
      if (unit.n + Number(args[0]) > 2) unit.last = 'full'
      else { unit.n += Number(args[0]); unit.last = 'added' }
    } else if (name === 'reset') { unit.n = 0; unit.last = 'reset' }
    else throw new Error(name)
  }
  const autoreviewSee = (unit) => [unit.n, unit.last]
  AUTOREVIEW_LOOP
}
test()
";

/// Runs a program in `dir`, or gives None if that can't be started here.
fn run(dir: &Path, program: &str, arguments: &[&str]) -> Option<(bool, String)> {
    let output = Command::new(program).args(arguments).current_dir(dir).env("GOFLAGS", "-mod=mod").env("GO111MODULE", "on").output().ok()?;
    let text = [output.stdout, output.stderr].concat();
    Some((output.status.success(), String::from_utf8_lossy(&text).into_owned()))
}

fn start(language: TestLanguage, code: &str) -> Option<(bool, String)> {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
    match language {
        TestLanguage::Python => {
            write("it.py", code);
            run(dir.path(), "python3", &["it.py"])
        }
        TestLanguage::Go => {
            write("it_test.go", code);
            write("go.mod", "module it\n\ngo 1.20\n");
            run(dir.path(), "go", &["test", "./..."])
        }
        TestLanguage::Rust => {
            write("it.rs", code);
            let built = run(dir.path(), "rustc", &["--edition", "2018", "-A", "warnings", "it.rs", "-o", "it"])?;
            if !built.0 { Some(built) } else { run(dir.path(), "./it", &[]) }
        }
        TestLanguage::TypeScript => {
            write("some.mts", "const x: number = 1\n");
            run(dir.path(), "node", &["--experimental-strip-types", "some.mts"]).filter(|(can, _)| *can)?;
            write("it.mts", code);
            run(dir.path(), "node", &["--experimental-strip-types", "it.mts"])
        }
        _ => {
            write("it.mjs", code);
            run(dir.path(), "node", &["it.mjs"])
        }
    }
}

/// Runs a driver with a table, and gives what became of the sequences.
fn went(language: TestLanguage, code: &str, table: &Table) -> Option<Vec<Went>> {
    let dir = tempfile::tempdir().unwrap();
    let results = dir.path().join("results.txt");
    let code = with_loop(code, language, &table.text, Loop::Writes(&results)).unwrap();
    let (_, output) = start(language, &code)?;
    let written = std::fs::read_to_string(&results).unwrap_or_else(|_| panic!("{output}"));
    Some(table.results(&written, "stopped"))
}

fn check_language(language: TestLanguage, code: &str, right: &str, wrong: &str) {
    let steps = counter();
    let observed = ["n".to_string(), "last".to_string()];
    let table = steps.table(steps.sequences(vec![], 600), true);
    let Some(all) = went(language, code, &table) else { return };
    assert!(all[..table.checks_from].iter().all(|went| *went == Went::AsExpected), "{language:?}: {all:?}");
    assert!(all[table.checks_from..].iter().all(|went| matches!(went, Went::Otherwise(..))), "{language:?}: {all:?}");
    assert_eq!(table.compares(&all, &observed), Compares::Yes);

    assert_eq!(code.matches(right).count(), 1);
    let bad = code.replace(right, wrong);
    let all = went(language, &bad, &table).unwrap();
    let failed: Vec<_> = (0..table.checks_from).filter(|&number| matches!(all[number], Went::Otherwise(..))).collect();
    assert!(!failed.is_empty() && failed.len() < table.checks_from, "{language:?}");
    // The one that is kept: only the calls that show it, and no file.
    let Went::Otherwise(step, got) = &all[failed[0]] else { unreachable!() };
    let sequence = Sequence(table.sequences[failed[0]].0[..*step].to_vec());
    let (words, expected) = (steps.in_words(&sequence), steps.end_of(&sequence));
    let small = steps.table(vec![sequence], false);
    let kept = |code: &str| with_loop(code, language, &small.text, Loop::Fails).unwrap();
    assert!(!kept(code).contains("RESULTS") && !kept(code).contains("@file"));
    assert_eq!(start(language, &kept(code)).map(|(passed, _)| passed), Some(true), "{language:?}");
    let (passed, output) = start(language, &kept(&bad)).unwrap();
    assert!(!passed && output.contains(&format!("after new, {words}: expected {expected}, got {got}")), "{language:?}: {output}");
}

#[test]
fn python_drivers_run() {
    check_language(TestLanguage::Python, PYTHON, "'added'\n        elif", "'added' if unit['n'] < 2 else 'full'\n        elif");
}

#[test]
fn go_drivers_run() {
    check_language(TestLanguage::Go, GO, "u.n, u.last = 0, \"reset\"", "u.last = \"reset\"");
}

#[test]
fn rust_drivers_run() {
    check_language(TestLanguage::Rust, RUST, "unit.n = 0;", "if unit.n == 2 { panic!(\"two\"); } unit.n = 0;");
}

#[test]
fn javascript_drivers_run() {
    check_language(TestLanguage::JavaScript, JAVASCRIPT, "unit.n = 0;", "if (unit.n === 2) throw new Error('two'); unit.n = 0;");
}

#[test]
fn typescript_drivers_run() {
    let code = JAVASCRIPT.replace("(unit, name, args)", "(unit: any, name: string, args: any)").replace("(unit) =>", "(unit: any) =>");
    check_language(TestLanguage::TypeScript, &code, "unit.n = 0;", "if (unit.n === 2) throw new Error('two'); unit.n = 0;");
}

#[test]
fn a_unit_that_can_not_be_made_is_a_difference() {
    let steps = counter();
    let table = steps.table(steps.sequences(vec![], 60), true);
    let codes = [
        (TestLanguage::Python, PYTHON.replace("return {'n': 0, 'last': 'nothing'}", "raise ValueError('boom')")),
        (TestLanguage::Go, GO.replace("{ return &unit{0, \"nothing\"} }", "{ panic(\"boom\") }")),
        (TestLanguage::Rust, RUST.replace("Unit { Unit { n: 0, last: \"nothing\".into() } }", "Unit { panic!(\"boom\") }")),
        (TestLanguage::JavaScript, JAVASCRIPT.replace("({ n: 0, last: 'nothing' })", "{ throw new Error('boom') }")),
    ];
    for (language, code) in codes {
        let Some(all) = went(language, &code, &table) else { continue };
        assert!(all.iter().all(|went| matches!(went, Went::Otherwise(0, got) if got.contains("boom"))), "{language:?}: {all:?}");
        let found = steps.difference(&table.sequences[0], &Went::AsExpected, &all[0]).unwrap();
        assert_eq!((found.sequence.0.len(), found.before.as_str()), (0, "0 | nothing"));
        assert_eq!(table.compares(&all, &["n".into(), "last".into()]), Compares::Unknown);
    }
}

#[test]
fn what_ends_a_test_ends_only_its_sequence() {
    let steps = counter();
    let reset = steps.calls.iter().position(|call| call == "reset").unwrap();
    let table = steps.table(vec![Sequence(vec![reset]), Sequence(vec![(reset + 1) % 3])], false);
    let codes = [
        (TestLanguage::Python, PYTHON.replace("unit['n'], unit['last'] = 0, 'reset'", "raise SystemExit('boom')"), "SystemExit"),
        (TestLanguage::Go, GO.replace("last string\n", "last string\n\tt *testing.T\n").replace("\"nothing\"}", "\"nothing\", t}").replace("u.n, u.last = 0, \"reset\"", "u.t.Fatal()"), "t.Fatal"),
        (TestLanguage::Go, GO.replace("u.n, u.last = 0, \"reset\"", "panic(nil)"), "nil"),
    ];
    for (language, code, why) in codes {
        let Some(all) = went(language, &code, &table) else { continue };
        assert!(matches!(&all[0], Went::Otherwise(1, got) if got.contains(why)), "{language:?}: {all:?}");
        assert_eq!(all[1], Went::AsExpected);
    }
}

/// The test that is kept has what the old code gave, which can have any character.
#[test]
fn a_kept_test_can_have_any_text() {
    let steps = counter();
    let reset = steps.calls.iter().position(|call| call == "reset").unwrap();
    let codes = [
        (TestLanguage::Python, PYTHON.replace("0, 'reset'", r#"0, """a"b'c`d\\e${f}\n\0 g """"#)),
        (TestLanguage::Go, GO.replace("0, \"reset\"", r#"0, "a\"b'c`d\\e${f}\n\x00 g ""#)),
        (TestLanguage::Rust, RUST.replace(r#"unit.last = "reset""#, r#"unit.last = "a\"b'c`d\\e${f}\n\u{202e} g ""#)),
        (TestLanguage::JavaScript, JAVASCRIPT.replace("unit.last = 'reset'", r#"unit.last = 'a"b\'c`d\\e${f}\n\ud800 g '"#)),
    ];
    for (language, code) in codes {
        let table = steps.table(vec![Sequence(vec![reset])], false);
        let Some(went) = went(language, &code, &table) else { continue };
        let Went::Otherwise(1, got) = &went[0] else { panic!("{language:?}: {went:?}") };
        assert_eq!(got, r#"0 | a"b'c`d\e${f}?? g "#, "{language:?}");
        let text = steps.table_of(&table.sequences[0], got);
        let kept = with_loop(&code, language, &text, Loop::Fails).unwrap();
        let (passed, output) = start(language, &kept).unwrap();
        assert!(passed, "{language:?}: {output}");
    }
}

#[test]
fn a_go_driver_has_a_file_of_its_own() {
    let table = "new | 0\n";
    let problem = with_loop("func TestIt(t *testing.T) {\n\tAUTOREVIEW_LOOP\n}\n", TestLanguage::Go, table, Loop::Fails);
    assert!(problem.unwrap_err().contains("package"));
    let text = GO.replace("type unit", "/*\npackage it\n*/\ntype unit");
    let text = format!("// Of a/*.go\n/* Of the\npackage this\n*/\n{text}");
    let code = with_loop(&text, TestLanguage::Go, table, Loop::Writes(Path::new("/tmp/x"))).unwrap();
    assert_eq!(code.matches("package main\n\nimport autoreviewOS").count(), 1);
    assert_eq!(code.matches("import autoreviewOS").count(), 1);
}

#[test]
fn a_test_that_does_not_compare_is_found() {
    let steps = counter();
    let table = steps.table(steps.sequences(vec![], 100), true);
    let lazy = PYTHON.replace("[unit['n'], unit['last']]", "autoreview_expected.split(' | ')");
    if let Some(all) = went(TestLanguage::Python, &lazy, &table) {
        assert!(matches!(table.compares(&all, &["n".into(), "last".into()]), Compares::No(why) if why.contains("compare `n`")));
    }
    // Also if another value is wrong.
    let copies = PYTHON.replace("[unit['n'], unit['last']]", "[autoreview_expected.split(' | ')[0], unit['last'].replace('added', 'more')]");
    if let Some(all) = went(TestLanguage::Python, &copies, &table) {
        assert!(matches!(table.compares(&all, &["n".into(), "last".into()]), Compares::No(why) if why.contains("compare `n`")), "{all:?}");
    }
    let polite = PYTHON.replace("raise LookupError(name)", "pass");
    if let Some(all) = went(TestLanguage::Python, &polite, &table) {
        assert!(matches!(table.compares(&all, &["n".into(), "last".into()]), Compares::No(why) if why.contains(UNKNOWN)));
    }
}

#[test]
fn a_run_that_is_stopped_fails_where_it_stood() {
    let steps = counter();
    let table = steps.table(vec![Sequence(vec![0, 1]), Sequence(vec![1]), Sequence(vec![2])], false);
    let all = table.results("at 1\nat 2\nat 3\nat 4\ndiffers 4 x | y\nat 6\nat 7", "it doesn't finish");
    assert_eq!(all, [Went::AsExpected, Went::Otherwise(0, "x | y".into()), Went::Otherwise(1, "it doesn't finish".into())]);
    assert_eq!(table.results("at 1\nat 2", "x")[1..], [Went::NotRun, Went::NotRun]);
    // Steps that are missing, or come in another order.
    assert_eq!(table.results("at 1\nend", "x"), [Went::NotRun, Went::NotRun, Went::NotRun]);
    assert_eq!(table.results("at 1\nat 3\nat 4\nat 5\nat 6\nend", "x"), [Went::NotRun, Went::AsExpected, Went::NotRun]);
    assert_eq!(table.results("at 1\ndiffers 3 a\nat 4\nat 5\nend\ndiffers 5 a", "x"), [Went::NotRun, Went::AsExpected, Went::NotRun]);
    // The tested code can write to it too.
    let long = format!("at 1\nat 2\ndiffers 2 a\u{1b}{}\nend", "x".repeat(10_000));
    let Went::Otherwise(_, got) = &table.results(&long, "x")[0] else { panic!() };
    assert!(got.starts_with("a?x") && got.chars().count() == MOST_SEEN, "{got}");
    assert_eq!(table.results("junk\nat 99\nat 0\ndiffers\n", "x"), [Went::NotRun, Went::NotRun, Went::NotRun]);
}

#[test]
fn only_declarations_that_name_no_file_are_allowed() {
    assert_eq!(forbidden("# use \"x\"\nmodel \"m\"\nvar x: 0..1 = 0\naction a:\n    x = 1\n"), None);
    for bad in ["use \"/etc/passwd\" as x", "refines \"x\"", "actor A:", "check:", "@bind x", "\ruse \"x\" as x", "\u{a0}use \"x\" as x"] {
        assert!(forbidden(&format!("model \"m\"\n{bad}\n")).is_some(), "{bad}");
    }
}

fn read(model: &str, observed: &[&str]) -> Result<Steps, Unusable> {
    read_model(model, &observed.iter().map(|name| name.to_string()).collect::<Vec<_>>(), &ExecutionConfig::default())
}

#[test]
fn arguments_stay_in_the_order_of_the_action() {
    let Arguments(values) = serde_json::from_str(r#"{"pos": 1, "len": 2}"#).unwrap();
    assert_eq!(values, [serde_json::json!(1), serde_json::json!(2)]);
}

#[test]
fn a_difference_is_where_the_two_sides_part() {
    let steps = counter();
    let add = steps.calls.iter().position(|call| call == "add 1").unwrap();
    let sequence = Sequence(vec![add; 3]);
    let at = |step, got: &str| Went::Otherwise(step, got.into());
    let found = |base: &Went, head: &Went| steps.difference(&sequence, base, head).map(|found| (found.sequence.0.len(), found.before, found.after, found.is_by_model));
    let as_text = |a: usize, b: &str, c: &str, d| Some((a, b.to_string(), c.to_string(), d));
    let right = Went::AsExpected;
    assert_eq!(found(&right, &right), None);
    assert_eq!(found(&right, &at(2, "x")), as_text(2, "2 | added", "x", true));
    assert_eq!(found(&at(2, "x"), &right), as_text(2, "x", "2 | added", false));
    assert_eq!(found(&at(3, "x"), &at(1, "y")), as_text(1, "1 | added", "y", true));
    assert_eq!(found(&at(1, "x"), &at(1, "y")), as_text(1, "x", "y", false));
    assert_eq!(found(&at(1, "x"), &at(1, "x")), None);
    assert_eq!(found(&right, &Went::NotRun), None);
    assert_eq!(steps.table_of(&Sequence(vec![add]), "7 | x"), "new | 0 | nothing\nadd 1 | 7 | x\n");
    assert_eq!(steps.table_of(&Sequence(vec![]), "7 | x"), "new | 7 | x\n");
}

/// With the real program, where that is installed.
#[test]
fn models_are_checked_and_read() {
    if !is_installed() {
        return;
    }
    let guide = GUIDE.split("```").nth(1).unwrap();
    let steps = read(guide, &["result"]).unwrap();
    assert!(steps.states() > 5 && steps.calls.contains(&"give 2".to_string()), "{steps:?}");
    let start = "model \"m\"\nvar x: 0..2 = 0\nvar s: set of 0..1 = {}\n";
    let problem = |rest: &str, observed: &[&str]| match read(&format!("{start}{rest}"), observed) {
        Err(Unusable::Model(problem)) => problem,
        other => panic!("{rest}: {other:?}"),
    };
    let fine = "action a:\n    x = 1\n";
    for (rest, observed, expected) in [
        ("action a:\n    x = y\n", "x", "can't read"),
        ("action a:\n    x += 1\n", "x", "own rules"),
        ("action a:\n    x = 1\nexpect \"zero\": always x == 0\n", "x", "own rules"),
        ("action a:\n    pick y from 0..1\n    x = y\n", "x", "choice"),
        ("action a:\n    s = {}\n", "x", "Nothing ever changes"),
        ("action new:\n    x = 1\n", "x", "called `new`"),
        (fine, "s", "only variables"),
        (fine, "z", "no variable"),
    ] {
        let found = problem(rest, &[observed]);
        assert!(found.contains(expected), "{rest}: {found}");
    }
    // A call that the model leaves out is in no sequence, also where none is left.
    let steps = read(&format!("{start}action a(n: 1..2):\n    when x + n <= 2\n    x += n\n"), &["x"]).unwrap();
    let words: Vec<_> = steps.sequences(vec![], 60).iter().map(|sequence| steps.in_words(sequence)).collect();
    assert_eq!(words, ["a 1, a 1", "a 2"]);
    assert_eq!(steps.covered(&steps.sequences(vec![], 60)), (3, 3));
    let long = format!("model \"m\"\ntype N = {}\nvar l: list of N max 9 = []\naction a:\n    when len(l) < 9\n    l = append(l, {0})\n", "x".repeat(50));
    let long = long.replace("= x", "= y | x");
    let problem_of = |text: &str, observed: &str| match read(text, &[observed]) {
        Err(Unusable::Model(problem)) => problem,
        other => panic!("{text}: {other:?}"),
    };
    assert!(problem_of(&long, "l").contains("300 letters"));
    // Names that are alike count each by itself.
    let alike = "model \"m\"\ntype K = a | b | c | d | e | f | g\nvar l: list of K max 7 = []\naction put(k: K):\n    when len(l) < 7 and k not in l\n    l = append(l, k)\naction pop:\n    when len(l) > 0\n    l = rest(l)\n";
    assert!(problem_of(alike, "l").contains("10000 states"));
    let jump = "model \"m\"\nvar n: 0..999 = 0\naction jump(x: 0..999):\n    when n == 0\n    n = x\n";
    assert!(problem_of(jump, "n").contains("200 different calls"));
    let steps_of = |text: &str, observed: &str| read(text, &[observed]).unwrap();
    let two = steps_of("model \"m\"\nvar l: list of 0..1 max 2 = []\naction put(pos: 0..1, len_of: list of 0..1 max 2):\n    l = len_of\n", "l");
    let call = two.sequence("new, put 1 [0, 1], put 0 []").unwrap();
    assert_eq!((two.in_words(&call).as_str(), two.end_of(&call).as_str()), ("put 1 [0,1], put 0 []", "[]"));
    // One call after the other: neither long sequences nor much work.
    let tick = |count: usize| steps_of(&format!("model \"m\"\nvar n: 0..{} = 0\naction tick:\n    n = (n + 1) mod {count}\n", count - 1), "n");
    assert_eq!(tick(3).sequences(vec![], 5000).iter().map(|sequence| sequence.0.len()).max(), Some(14));
    let far = tick(30).sequences(vec![], 5000);
    assert_eq!((far.len(), far[0].0.len()), (1, 33));
    assert!(!tick(3).shorter(&far[0], 20).is_empty());
    assert!(tick(3).shorter(&Sequence(vec![0; 2000]), 20).is_empty());
    let named = |text: &str| steps.sequence(text).map(|sequence| steps.in_words(&sequence));
    assert_eq!(named("new, a 1,  a  1").as_deref(), Some("a 1, a 1"));
    assert_eq!((named("a 2, a 1"), named("a 1, b")), (None, None));
    assert_eq!(steps.shorter(&steps.sequence("a 1, a 1").unwrap(), 9), [steps.sequence("a 1").unwrap()]);
    assert!(problem(fine, &[]).contains("names no variable"));
}
