use super::*;

const JAR: &str = "model \"Jar\"\nvar cookies: 0..2 = 2\nvar eaten: 0..2 = 0\naction take:\n    when cookies > 0\n    cookies -= 1\n    eaten += 1\ndone when cookies == 0\nexpect \"sum\": always cookies + eaten == 2\n";

fn checkout(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in files {
        std::fs::create_dir_all(dir.path().join(name).parent().unwrap()).unwrap();
        std::fs::write(dir.path().join(name), text).unwrap();
    }
    dir
}

/// The review of a change from `base` to `head`, or none without Qedo.
fn review(base: &[(&str, &str)], head: &[(&str, &str)]) -> Option<Review> {
    if !Command::new("qedo").arg("--version").output().is_ok_and(|run| run.status.success()) {
        eprintln!("skipped: no qedo");
        return None;
    }
    let mut changed: Vec<_> = base.iter().chain(head).filter(|file| !(base.contains(file) && head.contains(file))).map(|(name, _)| name.to_string()).collect();
    changed.sort();
    changed.dedup();
    let (before, after) = (checkout(base), checkout(head));
    let review = compare(before.path(), after.path(), &changed, 60, &ExecutionConfig::default());
    let left: Vec<_> = std::fs::read_dir(after.path()).unwrap().map(|entry| entry.unwrap().file_name()).filter(|name| name.to_string_lossy().starts_with("autoreview-")).collect();
    assert!(left.is_empty(), "{left:?}");
    Some(review)
}

fn results(review: &Review) -> Vec<(&str, &str)> {
    review.models.iter().map(|model| (model.file.as_str(), model.result.label())).collect()
}

#[test]
fn a_rule_that_the_change_breaks() {
    let wrong = JAR.replace("eaten += 1", "eaten += 0");
    let Some(review) = review(&[("a/jar.qed", JAR), ("same.qed", JAR)], &[("a/jar.qed", &wrong), ("same.qed", JAR)]) else { return };
    assert_eq!(results(&review), [("a/jar.qed", "fails")]);
    let [finding] = &review.findings[..] else { panic!("{:?}", review.findings) };
    assert_eq!(finding.severity, Severity::High);
    assert_eq!((finding.location.range.start_line, finding.location.snippet.as_str()), (9, "expect \"sum\": always cookies + eaten == 2"));
    assert_eq!(finding.title, "Model \"Jar\": the rule \"sum\" fails");
    assert_eq!(finding.message, "In the model \"Jar\" in a/jar.qed, the rule \"sum\" fails. It held before this change.\n\n0. initial state: cookies = 2, eaten = 0\n1. take: cookies = 1\n\nTo see it: `qedo check a/jar.qed`");
    assert!(review.gaps.is_empty());
}

#[test]
fn what_was_wrong_before_is_no_finding() {
    let wrong = JAR.replace("eaten += 1", "eaten += 0");
    let more = format!("{wrong}expect \"more\": always cookies <= 2\n");
    let mistake = JAR.replace("0..2 = 2", "Foo = 2");
    let base = [("fails.qed", wrong.as_str()), ("mistake.qed", &mistake), ("open.qed", "model \"O\"\nvar x: (0..1 = 0\n")];
    let mistakes = format!("{mistake}\nvar more: 0..1 = 0\n");
    let head = [("fails.qed", more.as_str()), ("mistake.qed", &mistakes), ("open.qed", "model \"O\"\nvar y: (0..1 = 0\n")];
    let Some(review) = review(&base, &head) else { return };
    assert_eq!(results(&review), [("fails.qed", "failed-before"), ("mistake.qed", "mistake-before"), ("open.qed", "mistake-before")]);
    assert!(review.findings.is_empty() && review.gaps.is_empty());
}

#[test]
fn new_rules_models_and_mistakes() {
    let rule = format!("{JAR}expect \"never one\": always cookies != 1\n");
    let mistake = JAR.replace("0..2 = 2", "Foo = 2");
    let stuck = JAR.replace("done when cookies == 0\n", "");
    let base = [("mistake.qed", JAR), ("rule.qed", JAR)];
    let head = [("mistake.qed", mistake.as_str()), ("new.qed", &stuck), ("rule.qed", &rule)];
    let Some(review) = review(&base, &head) else { return };
    let found: Vec<_> = review.findings.iter().map(|finding| (finding.location.path.as_str(), finding.location.range.start_line, finding.severity, finding.source.rule_id.as_deref().unwrap())).collect();
    assert_eq!(found, [("mistake.qed", 2, Severity::Medium, MISTAKE), ("new.qed", 1, Severity::Medium, FAILS), ("rule.qed", 10, Severity::Medium, FAILS)]);
    assert!(review.findings[0].message.contains("there is no type named 'Foo'. Qedo could check it before this change."));
    assert!(review.findings[1].message.contains("the check \"no deadlock\" fails. The model is new, or has a new name and place."));
    assert!(review.findings[1].message.contains("no step is possible here"));
    assert!(review.findings[2].message.contains("The rule is new"));
}

#[test]
fn a_module_that_other_models_read() {
    let user = "use \"lib/defs.qed\" as D\nmodel \"User\"\nvar x: 0..5 = 0\naction go:\n    when x < D.most\n    x += 1\ndone when x == D.most\nexpect \"small\": always x <= 2\n";
    let Some(review) = review(
        &[("lib/defs.qed", "model \"Defs\"\ndef most = 2\n"), ("user.qed", user)],
        &[("lib/defs.qed", "model \"Defs\"\ndef most = 3\n"), ("user.qed", user)],
    ) else {
        return;
    };
    // Definitions alone have no steps, which is no deadlock.
    assert_eq!(results(&review), [("lib/defs.qed", "holds"), ("user.qed", "fails")]);
    assert_eq!(review.findings.len(), 1);
}

#[test]
fn one_of_several_models_in_a_file() {
    let other = "model \"It's\"\nvar x: 0..1 = 0\naction go:\n    when x == 0\n    x = 1\ndone when x == 1\nexpect \"one\": always x <= 1\n\n";
    let wrong = JAR.replace("eaten += 1", "eaten += 0");
    let Some(review) = review(&[("two.qed", &format!("{other}{JAR}"))], &[("two.qed", &format!("{other}{wrong}"))]) else { return };
    assert_eq!(results(&review), [("two.qed", "fails")]);
    let finding = &review.findings[0];
    assert_eq!((finding.location.range.start_line, finding.location.snippet.as_str()), (17, "expect \"sum\": always cookies + eaten == 2"));
    assert!(finding.message.ends_with("`qedo check --model Jar two.qed`"));
    // The lines in Qedo's own sentences are those of the file too.
    let stuck = JAR.replace("done when cookies == 0\n", "");
    let review = self::review(&[("two.qed", &format!("{other}{JAR}"))], &[("two.qed", &format!("{other}{stuck}"))]).unwrap();
    assert!(review.findings[0].message.contains("(line 13)"), "{}", review.findings[0].message);
}

#[test]
fn models_that_move_or_go() {
    let named = |name: &str| JAR.replace("\"Jar\"", &format!("\"{name}\""));
    let (a, b, c) = (named("A"), named("B"), named("C"));
    let Some(review) = review(&[("a.qed", &a), ("b.qed", &b), ("c.qed", &c)], &[("new/a.qed", &a), ("b.qed", &named("Other"))]) else { return };
    // Moved without a change of the text: the same model. The other has a new name.
    assert_eq!(results(&review), [("b.qed", "holds")]);
}

#[test]
fn nothing_outside_is_quoted() {
    let secret = checkout(&[("secret.txt", "hunter2 is it\n")]);
    let named = format!("use \"{}\" as S\nmodel \"M\"\n", secret.path().join("secret.txt").display());
    let Some(review) = review(&[], &[("m.qed", &named), ("build/ok.qed", JAR)]) else { return };
    assert_eq!(results(&review), [("build/ok.qed", "holds"), ("m.qed", "mistake")]);
    assert!(!format!("{review:?}").contains("hunter2"));
    // The command would quote it.
    assert!(review.findings[0].message.contains("there is no such file in the repository. ") && !review.findings[0].message.contains("To see it"));
}

#[test]
fn constants_that_the_model_tries() {
    let base = "model \"S\"\nconst N = 1\nvar x: 0..9 = 0\naction go:\n    when x < N\n    x += 1\ndone when x == N\nexpect \"small\": always x <= 1\ncheck:\n    N in {1}\n";
    let Some(review) = review(&[("s.qed", base)], &[("s.qed", &base.replace("{1}", "{1, 2, 3}"))]) else { return };
    let message = &review.findings[0].message;
    assert!(message.contains("With N = 2:\n0. initial state: x = 0\n1. go: x = 1\n2. go: x = 2\n"), "{message}");
}

#[cfg(unix)]
mod fake {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// The review with a program in the place of Qedo.
    fn with(script: &str, time_limit_sec: u64) -> Review {
        let head = checkout(&[("jar.qed", JAR)]);
        let base = checkout(&[("jar.qed", "model \"Jar\"\n")]);
        let bin = checkout(&[("qedo", &format!("#!/bin/sh\n{script}\n"))]);
        let program = bin.path().join("qedo");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        run(program.to_str().unwrap(), &base, &head, time_limit_sec)
    }

    fn run(program: &str, base: &tempfile::TempDir, head: &tempfile::TempDir, time_limit_sec: u64) -> Review {
        let end = Instant::now() + Duration::from_secs(time_limit_sec);
        let checker = Checker { program, execution: &ExecutionConfig::default(), end, time_limit_sec };
        checker.compare(base.path(), head.path(), &["jar.qed".into()])
    }

    fn gap(review: &Review) -> (&str, &str) {
        assert!(review.findings.is_empty());
        let [gap] = &review.gaps[..] else { panic!("{:?}", review.gaps) };
        (gap.reason, &gap.detail)
    }

    /// One model whose digest is that of its text.
    const LIST: &str = r#"list() { printf '{"version":1,"errors":[],"models":[{"name":"Jar","file":"jar.qed","line":1,"digest":"%s","reads":[],"errors":[]}]}' "$(wc -c < jar.qed)"; }"#;

    #[test]
    fn a_qedo_that_is_missing_old_or_new() {
        let empty = checkout(&[]);
        let missing = run("/nonexistent/qedo", &empty, &checkout(&[("jar.qed", JAR)]), 60);
        assert_eq!(gap(&missing).0, "tool_unavailable");
        assert!(gap(&with("exit 2", 60)).1.contains("has no `qedo links`"));
        assert!(gap(&with(r#"echo '{"version":2,"models":[],"errors":[]}'"#, 60)).1.contains("prints version 2"));
        assert_eq!(gap(&with("echo oops; exit 1", 60)).0, "tool_failed");
    }

    #[test]
    fn a_check_that_ends_early_is_a_gap() {
        let crash = with(&format!("{LIST}\n[ $1 = links ] && list || kill -9 $$"), 60);
        assert_eq!(gap(&crash).0, "check_unfinished");
        assert_eq!(results(&crash), [("jar.qed", "unfinished")]);
        let checked = |incomplete: &str, verdict: &str| {
            let result = format!(r#"{{"models":[{{"units":[0],"check":{{"states":5,"incomplete":[{incomplete}],"results":[{{"name":"r","verdict":"{verdict}"}}]}}}}]}}"#);
            with(&format!("{LIST}\n[ $1 = links ] && list || echo '{result}'"), 60)
        };
        let late = checked("\"time\"", "holds");
        assert_eq!(gap(&late).0, "check_unfinished");
        assert_eq!(results(&late), [("jar.qed", "unfinished")]);
        for (incomplete, verdict, result) in [("\"constraint\"", "holds", "holds"), ("\"max states\"", "holds", "unfinished"), ("\"depth\"", "holds", "unfinished"), ("\"simulation\"", "holds", "unfinished"), ("\"int\"", "holds", "unfinished"), ("\"constraint\", \"list\"", "holds", "unfinished"), ("", "unknown", "unfinished"), ("", "witnessed", "holds")] {
            let review = checked(incomplete, verdict);
            assert_eq!(results(&review), [("jar.qed", result)]);
            assert!(review.gaps.is_empty() && review.findings.is_empty());
        }
    }

    #[test]
    fn the_time_is_for_all_models() {
        let review = with(&format!("{LIST}\n[ $1 = links ] && {{ sleep 1; list; }} || exit 0"), 1);
        assert_eq!(gap(&review), ("check_unfinished", "Qedo had no time left to list the models, so they were not checked (qedo.timeLimitSec is 1)."));
        let review = with(&format!("{LIST}\n[ $1 = links ] && {{ sleep 0.6; list; }} || exit 0"), 1);
        assert_eq!(gap(&review), ("check_unfinished", "Qedo had no time left for \"Jar\" in jar.qed (qedo.timeLimitSec is 1)."));
        assert!(review.models.is_empty());
    }
}

#[test]
fn a_check_that_was_cut_short_before() {
    let base = "model \"C\"\nvar x: 0..200 = 0\naction up:\n    when x < 200\n    x += 1\ndone when x == 200\nexpect \"small\": always x <= 100\ncheck:\n    max states 50\n";
    let Some(cut) = review(&[("c.qed", base)], &[("c.qed", &base.replace("50", "900"))]) else { return };
    assert_eq!(cut.findings[0].severity, Severity::Medium);
    assert!(cut.findings[0].message.contains("did not look at everything (max states)"), "{}", cut.findings[0].message);
    // And one that is cut short now does not hold.
    for limit in ["max states 40", "max depth 3"] {
        let cut = review(&[("c.qed", base)], &[("c.qed", &base.replace("max states 50", limit))]).unwrap();
        assert_eq!(results(&cut), [("c.qed", "unfinished")], "{limit}");
        assert!(cut.findings.is_empty());
    }
    // A rule that held says more than one that is new and has a shorter run.
    let rules = JAR.replace("eaten += 1", "eaten += 0").replace("expect", "expect \"new\": always cookies < 2\nexpect");
    let both = review(&[("jar.qed", JAR)], &[("jar.qed", &rules)]).unwrap();
    assert!(both.findings[0].title.contains("\"sum\"") && both.findings[0].severity == Severity::High);
}

#[test]
fn a_failure_that_moves_with_its_model_is_no_finding() {
    let wrong = JAR.replace("eaten += 1", "eaten += 0");
    let new = JAR.replace("Jar", "New");
    let Some(moved) = review(&[("a.qed", &wrong)], &[("a.qed", &new), ("b.qed", &wrong)]) else { return };
    assert_eq!(results(&moved), [("a.qed", "holds")]);
    // The new one in its place did not hold before.
    let moved = review(&[("a.qed", JAR)], &[("a.qed", &new.replace("eaten += 1", "eaten += 0")), ("b.qed", JAR)]).unwrap();
    assert_eq!(moved.findings[0].severity, Severity::Medium);
}

#[test]
fn a_model_that_waits_for_its_readers() {
    let part = "model \"Part\"\nvar x: 0..1 = 0\naction go:\n    when x == 0\n    x = 1\n";
    let (reader, broken) = ("use \"part.qed\" as P\nmodel \"All\"\nvar y: 0..1 = 0\naction back:\n    y = 1 - y\n", "use \"part.qed\" as P\nmodel \"All\"\nvar y: = 0\n");
    let Some(read) = review(&[], &[("part.qed", part), ("all.qed", reader)]) else { return };
    assert_eq!(results(&read), [("all.qed", "holds"), ("part.qed", "holds")]);
    assert!(read.models[1].detail.contains("can stop for good by itself"));
    let bound = format!("{part}check:\n    explore only where x < 1\n");
    let bound = review(&[], &[("part.qed", &bound), ("all.qed", reader)]).unwrap();
    assert!(bound.models[1].detail.contains("(constraint)"), "{:?}", bound.models);
    let alone = review(&[], &[("part.qed", part), ("all.qed", broken)]).unwrap();
    assert_eq!(results(&alone), [("all.qed", "mistake"), ("part.qed", "fails")]);
}

#[test]
fn errors_in_steps_differ() {
    let snippet = |step: &str| {
        let text = format!("model \"M\"\nvar x: 0..2 = 0\nvar y: 0..2 = 0\naction go:\n    {step}\n");
        review(&[], &[("m.qed", &text)]).map(|review| review.findings[0].location.snippet.clone())
    };
    let Some(first) = snippet("x += 1") else { return };
    assert!(first.contains("'x'"), "{first}");
    assert_ne!(Some(first), snippet("y += 1"));
}

#[test]
fn generated_models_and_huge_limits() {
    let wrong = format!("# Code generated by x. DO NOT EDIT.\n{}", JAR.replace("eaten += 1", "eaten += 0"));
    let Some(review) = review(&[], &[("gen.qed", &wrong), ("jar.qed", JAR)]) else { return };
    assert_eq!(results(&review), [("jar.qed", "holds")]);
    let (base, head) = (checkout(&[]), checkout(&[("jar.qed", JAR)]));
    for linter_timeout_sec in [0, u64::MAX] {
        let execution = ExecutionConfig { linter_timeout_sec, ..ExecutionConfig::default() };
        assert_eq!(compare(base.path(), head.path(), &["jar.qed".into()], u64::MAX, &execution).models.len(), 1);
    }
}

#[test]
fn text_of_a_change_stays_text() {
    assert_eq!(plain("![x](http://e/a.png) <img> </b> `c` @team"), "![x] (http://e/a.png) < img> < /b> 'c' @ team");
    for same in ["a < b <= c", "x[1] (2)", "{a: [1, 2]}", "a@ b", "é[0]"] {
        assert_eq!(plain(same), same);
    }
}

#[test]
fn names_that_a_terminal_would_obey() {
    let named = JAR.replace("\"Jar\"", "\"J\u{1b}[2J\u{202e}ar\"").replace("eaten += 1", "eaten += 0");
    let Some(review) = review(&[], &[("jar.qed", &named)]) else { return };
    let shown = format!("{}{}{:?}", review.findings[0].title, review.findings[0].message, review.models[0].name);
    assert!(shown.contains("J [2J ar") && !shown.contains(['\u{1b}', '\u{202e}']), "{shown:?}");
}

/// The severity of the only finding and its text.
fn only(review: &Review) -> (Severity, &str) {
    let [finding] = &review.findings[..] else { panic!("{review:?}") };
    (finding.severity, &finding.message)
}

#[test]
fn a_range_that_qedo_takes_by_default() {
    let base = "model \"C\"\nvar x: int = 0\naction up:\n    x += 1\nexpect \"small\": always x < 10\n";
    let Some(wide) = review(&[("c.qed", base)], &[("c.qed", &format!("{base}check:\n    int in 0..20\n"))]) else { return };
    let (severity, message) = only(&wide);
    assert!(severity == Severity::Medium && message.contains("did not look at everything (int)"), "{message}");
    assert_eq!(results(&review(&[("c.qed", base)], &[("c.qed", &base.replace("+= 1", "+= 2"))]).unwrap()), [("c.qed", "unfinished")]);
}

#[test]
fn rules_and_checks_are_told_apart() {
    // By more than their first letters.
    let long = "n".repeat(210);
    let two = |second: usize| JAR.replace("expect \"sum\": always cookies + eaten == 2", &format!("expect \"{long}a\": always cookies == 2\nexpect \"{long}b\": always cookies >= {second}"));
    let Some(hidden) = review(&[("jar.qed", &two(0))], &[("jar.qed", &two(1))]) else { return };
    let (severity, message) = only(&hidden);
    assert!(severity == Severity::High && message.len() < 600, "{message}");
    // A rule with the name of a check that failed before.
    let named = |most: usize| format!("model \"D\"\nvar x: 0..3 = 0\naction up:\n    when x < 2\n    x += 1\nexpect \"no deadlock\": always x <= {most}\n");
    let rule = review(&[("d.qed", &named(3))], &[("d.qed", &named(1))]).unwrap();
    assert!(only(&rule).1.contains("the rule \"no deadlock\" fails. It held before this change."), "{}", only(&rule).1);
    // Another error in a step, and the same one with another number.
    let steps = |a: &str, b: &str| format!("model \"E\"\nvar x: 0..2 = 0\nvar y: 0..2 = 0\naction a:\n    x {a}\naction b:\n    y {b}\n");
    let other = review(&[("e.qed", &steps("= 1", "+= 1"))], &[("e.qed", &steps("+= 1", "= 1"))]).unwrap();
    assert!(only(&other).1.contains("Before this change it failed for another reason: b tried a step"), "{}", only(&other).1);
    let same = review(&[("e.qed", &steps("= 1", "+= 1"))], &[("e.qed", &steps("= 1", "+= 2"))]).unwrap();
    assert_eq!(results(&same), [("e.qed", "failed-before")]);
}

#[test]
fn a_model_that_was_elsewhere_or_unreadable() {
    let wrong = JAR.replace("eaten += 1", "eaten += 0");
    // Another model of the same name.
    let Some(other) = review(&[("x/q.qed", JAR)], &[("y/q.qed", &wrong)]) else { return };
    let (severity, message) = only(&other);
    assert!(severity == Severity::Medium && message.contains("in x/q.qed before this change"), "{message}");
    // A good one above the one that failed before.
    let good = format!("{JAR}\n{wrong}");
    let two = review(&[("jar.qed", &wrong)], &[("jar.qed", &good)]).unwrap();
    assert!(two.findings.is_empty(), "{two:?}");
    // Out of a folder that a review leaves out.
    let vendored = review(&[("vendor/a.qed", &wrong)], &[("a.qed", &wrong)]).unwrap();
    assert!(vendored.findings.is_empty() && vendored.models.is_empty(), "{vendored:?}");
    // No text before the change.
    let (base, head) = (checkout(&[]), checkout(&[("jar.qed", &wrong)]));
    std::fs::write(base.path().join("jar.qed"), [wrong.as_bytes(), b"# \xe9\n"].concat()).unwrap();
    let unread = compare(base.path(), head.path(), &["jar.qed".into()], 60, &ExecutionConfig::default());
    assert!(only(&unread).1.contains("is not known: Qedo could not read the file, as "), "{}", only(&unread).1);
}

#[test]
fn many_names_are_cut() {
    let names: Vec<_> = (0..12).map(|name| name.to_string()).collect();
    assert_eq!(some(&names), "0, 1, 2, 3, 4, 5, 6, 7, 8, 9 and 2 more");
    assert_eq!(some(&names[..2]), "0, 1");
    let small: String = (0..=MOST_MODELS).map(|name| format!("model \"M{name}\"\nvar x: = 0\n")).collect();
    let Some(many) = review(&[], &[("many.qed", &small)]) else { return };
    assert_eq!((many.models.len(), many.gaps.len()), (MOST_MODELS, 1));
}

#[test]
fn a_long_value_still_changes() {
    let list = "model \"L\"\nvar l: list of 0..1 max 80 = []\naction add:\n    when len(l) < 80\n    l = l + [1]\ndone when len(l) == 80\nexpect \"short\": always len(l) < 75\n";
    let Some(long) = review(&[], &[("l.qed", list)]) else { return };
    assert!(only(&long).1.contains("75. add: l = [1, ") && !only(&long).1.contains("nothing changes"), "{}", only(&long).1);
}

fn model(name: &str, file: &str, several: bool) -> Model {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let digest = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed).to_string();
    Model { name: Some(name.into()), file: file.into(), digest, text: several.then(String::new), ..Model::default() }
}

#[test]
fn pairs_by_file_and_name_first() {
    let shown = |after: &[Model], before: &[Model]| -> Vec<_> {
        pairs::pairs(after, before).into_iter().map(|(_, old)| old.map(|old| format!("{}:{}", old.file, old.name.as_deref().unwrap()))).collect()
    };
    let some = |text: &str| Some(text.to_owned());
    let (a, b) = (|file| model("A", file, false), |file| model("B", file, false));
    // The files changed places.
    assert_eq!(shown(&[a("1"), b("2")], &[b("1"), a("2")]), [some("2:A"), some("1:B")]);
    // Moved.
    assert_eq!(shown(&[a("3"), b("2")], &[a("1"), b("2")]), [some("1:A"), some("2:B")]);
    // Two could be it.
    assert_eq!(shown(&[a("3"), a("4")], &[a("1")]), [None, None]);
    // Moved, and another model is in its old place.
    assert_eq!(shown(&[model("New", "1", false), a("2")], &[a("1")]), [None, some("1:A")]);
    // The same text goes before the same name.
    let text = |name, file, digest: &str| Model { digest: digest.into(), ..model(name, file, false) };
    assert_eq!(shown(&[text("A", "3", "x"), text("A", "4", "y")], &[text("A", "1", "y"), text("A", "2", "z")]), [some("2:A"), some("1:A")]);
    // Several of one name in one file, one of them new.
    let two = |name| model(name, "1", true);
    assert_eq!(shown(&[two("A"), two("A"), two("C")], &[two("A"), two("B")]), [some("1:A"), None, None]);
    // One of several has a new name.
    assert_eq!(shown(&[two("A"), two("C")], &[two("A"), two("B")]), [some("1:A"), some("1:B")]);
}

#[test]
fn commands_are_safe_to_paste() {
    let shown = |name: &str, file: &str, several| command(&model(name, file, several)).unwrap_or_default();
    assert_eq!(shown("Jar", "a/jar.qed", false), "qedo check a/jar.qed");
    assert_eq!(shown("It's; rm x", "a b.qed", true), r"qedo check --model 'It'\''s; rm x' 'a b.qed'");
    assert_eq!(shown("Jar", "-x$(id).qed", false), "qedo check './-x$(id).qed'");
    // Nothing that a backtick would end or a terminal would obey.
    assert_eq!(shown("a`;id;`", "a.qed", true), "");
    assert_eq!(shown("a`;id;`", "a.qed", false), "qedo check a.qed");
    assert_eq!(shown("Jar", "a`b.qed", false), "");
    assert_eq!(shown("Jar", "a\nb.qed", false), "");
}

#[test]
fn a_long_run_is_cut_and_a_loop_is_named() {
    let state = |x: usize| format!(r#"{{"globals":{{"x":{{"k":"int","v":{x}}},"all":{{"k":"map","entries":[[{{"k":"enum","v":"a"}},{{"k":"set","items":[{{"k":"none"}},{{"k":"bool","v":true}}]}}]]}}}},"actors":[{{"copy":"P[1]","vars":{{"y":{{"k":"variant","v":"Go","fields":[{{"name":"n","value":{{"k":"tuple","items":[]}}}}]}}}},"at":"start"}}],"channels":[{{"name":"c","messages":[{{"k":"actor","v":"P[1]"}}]}}]}}"#);
    let steps: Vec<_> = (0..50).map(|x| format!(r#"{{"text":"step","state":{}}}"#, state(x))).collect();
    let document = format!(
        r#"{{"models":[{{"units":[0],"properties":[{{"name":"r","line":4}}],"check":{{"states":50,"incomplete":[],"error":null,"results":[{{"name":"r","binding":"c = P[1]","verdict":"fails","trace":{{"loop_start":3,"failure":null,"waiting":["P[1] could go"],"steps":[{}]}}}}]}}}}]}}"#,
        steps.join(",")
    );
    let Outcome::Checked(checked) = outcome::parse(document.as_bytes(), 1).unwrap() else { panic!() };
    let run = &checked.failures[0].run;
    let lines: Vec<_> = run.lines().collect();
    assert_eq!(lines[0], "With c = P[1]:");
    assert_eq!(lines[1], "0. step: P[1] is at = start, P[1].y = Go(n: ()), all = {a: {none, true}}, c = [P[1]], x = 0");
    assert_eq!(lines[10], "9. step: x = 9");
    assert_eq!(lines[11], "… 20 more steps …");
    assert_eq!(lines[12], "30. step: x = 30");
    assert_eq!(lines[31..], ["49. step: x = 49", "From here it goes on as after step 3, forever.", "P[1] could go"]);
}
