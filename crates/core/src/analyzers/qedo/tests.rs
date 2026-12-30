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
        // On a busy computer the time can be over before both sides are listed.
        let after_the_lists = || with(&format!("{LIST}\n[ $1 = links ] && {{ sleep 0.6; list; }} || exit 0"), 1);
        let review = (0..5).map(|_| after_the_lists()).find(|review| !gap(review).1.contains("to list the models")).expect("one of five has the time");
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

const CODE: &str = "package jar\n\ntype Jar struct{ cookies, eaten int }\n\nfunc (j *Jar) Take() { j.cookies-- }\n\nfunc (j *Jar) Look() {}\n";
/// A model with links to `jar.go`.
const LINKED: &str = "@location(\"jar.go\")\nmodel \"Jar\"\nvar cookies: 0..2 = 2\naction take:\n    when cookies > 0\n    cookies -= 1\naction look:\n    when cookies == 1\n    cookies = 1\ndone when cookies == 0\n";
const MAPPING: &str = "model: Jar\nsource: jar.go\nhost: Jar\naction.take: Take\naction.look: Look\n";
/// The same model in the comments of the code.
const COMMENTS: &str = "// @qedo.model Jar Jar\n// @qedo.var cookies: 0..2 = 2\n// @qedo.action take Take\n// @qedo.enabled cookies > 0\n// @qedo.ensures cookies == old(cookies) - 1\n// @qedo.done cookies == 0\n// @qedo.invariant \"few\": cookies <= 2\n";

/// Place, title and message of each finding about links.
fn broken(review: &Review) -> Vec<(String, &str, &str)> {
    assert!(review.findings.iter().all(|finding| finding.severity == Severity::Medium && finding.source.rule_id.as_deref() == Some(BROKEN)), "{review:?}");
    let place = |location: &Location| format!("{}:{}", location.path, location.range.start_line);
    review.findings.iter().map(|finding| (place(&finding.location), finding.title.as_str(), finding.message.as_str())).collect()
}

#[test]
fn code_that_a_model_no_longer_finds() {
    let renamed = CODE.replace("Take", "Grab");
    let Some(one) = review(&[("a/jar.qed", LINKED), ("a/jar.go", CODE)], &[("a/jar.qed", LINKED), ("a/jar.go", &renamed)]) else { return };
    let found = broken(&one);
    let message = "The action take of the model \"Jar\" in a/jar.qed belongs to Jar.Take in a/jar.go. Since this change Qedo does not find it: missing method Jar.Take. Until the model names the right code, tests that Qedo makes from it do not cover this code. Correct the name in the model, or remove the link if the code is meant to be gone.";
    assert_eq!(found, [("a/jar.qed:4".to_owned(), "Model \"Jar\" has lost the code of take", message)]);
    // The model did not change, so it is not checked.
    assert!(one.models.is_empty() && one.gaps.is_empty());
    assert_eq!(one.findings[0].location.snippet, "action take:");
    // Several, and the whole file.
    let both = renamed.replace("Look", "See");
    let two = review(&[("jar.qed", LINKED), ("jar.go", CODE)], &[("jar.qed", LINKED), ("jar.go", &both)]).unwrap();
    assert_eq!(two.findings.len(), 1);
    assert!(two.findings[0].message.contains("Also without their code since this change: take.") || two.findings[0].message.contains("Also without their code since this change: look."));
    let none = review(&[("jar.qed", LINKED), ("jar.go", CODE)], &[("jar.qed", LINKED)]).unwrap();
    let found = broken(&none);
    assert_eq!((found[0].0.as_str(), found[0].1), ("jar.qed:2", "Model \"Jar\" has lost its code"));
    assert!(found[0].2.starts_with("Before this change, Qedo found the code of the model \"Jar\" in jar.qed: Jar.Look in jar.go, Jar.Take in jar.go. Now it does not: "), "{found:?}");
}

#[test]
fn links_that_a_change_does_not_break() {
    let renamed = CODE.replace("Take", "Grab");
    let other = CODE.replace("Take", "Nab");
    let bound = LINKED.replace("action take", "@bind(\"Grab\")\naction take");
    let unlinked = LINKED.replace("@location(\"jar.go\")\n", "");
    let more = format!("{LINKED}action more:\n    when cookies == 1\n    cookies = 1\n");
    let mistake = LINKED.replace("0..2 = 2", "= 2");
    for (base, head) in [
        // Renamed in both, broken before, removed on purpose, never there, and a move of both.
        ([("jar.qed", LINKED), ("jar.go", CODE)], vec![("jar.qed", bound.as_str()), ("jar.go", &renamed)]),
        ([("jar.qed", LINKED), ("jar.go", &renamed)], vec![("jar.qed", LINKED), ("jar.go", &other)]),
        ([("jar.qed", LINKED), ("jar.go", CODE)], vec![("jar.qed", &unlinked), ("jar.go", &renamed)]),
        ([("jar.qed", LINKED), ("jar.go", CODE)], vec![("jar.qed", &more), ("jar.go", CODE)]),
        ([("jar.qed", LINKED), ("jar.go", CODE)], vec![("b/jar.qed", LINKED), ("b/jar.go", CODE)]),
        ([("jar.qed", LINKED), ("jar.go", CODE)], vec![("jar.go", &renamed)]),
    ] {
        let Some(review) = review(&base, &head) else { return };
        assert!(review.findings.is_empty(), "{:?}", review.findings);
    }
    // A mistake in the model says more than what it leads to.
    let wrong = review(&[("jar.qed", LINKED), ("jar.go", CODE)], &[("jar.qed", &mistake), ("jar.go", &renamed)]).unwrap();
    assert_eq!(wrong.findings.iter().map(|finding| finding.source.rule_id.as_deref().unwrap()).collect::<Vec<_>>(), [MISTAKE]);
}

#[test]
fn links_of_a_mapping_file() {
    let plain = LINKED.replace("@location(\"jar.go\")\n", "");
    let base = [("jar.qed", plain.as_str()), ("jar.go", CODE), ("jar.attach.yaml", MAPPING)];
    let head = |model: &str, code: &str, mapping: &str| review(&base, &[("jar.qed", model), ("jar.go", code), ("jar.attach.yaml", mapping)]);
    let Some(one) = head(&plain, &CODE.replace("Take", "Grab"), MAPPING) else { return };
    let found = broken(&one);
    assert_eq!(found[0].0, "jar.qed:3");
    assert!(found[0].2.contains("belongs to Jar.Take in jar.go, as jar.attach.yaml says. Since"), "{found:?}");
    let two = head(&plain, CODE, &MAPPING.replace("source: jar.go", "source: gone.go")).unwrap();
    assert!(broken(&two)[0].2.contains(", as jar.attach.yaml says: Jar.Look in jar.go, Jar.Take in jar.go. Now it does not: the source gone.go cannot be used"), "{two:?}");
    assert_eq!(two.gaps, []);
    // A new name of the model, which the mapping does not have.
    let three = head(&plain.replace("Jar", "Box"), CODE, MAPPING).unwrap();
    assert!(broken(&three)[0].2.contains("no model fits"), "{three:?}");
    let gone = review(&base, &base[..2]).unwrap();
    assert!(gone.findings.is_empty());
}

#[test]
fn a_model_in_comments() {
    let with = |comments: &str, code: &str| code.replace("\n\ntype", &format!("\n\n{comments}type"));
    let base = with(COMMENTS, CODE);
    let head = |text: &str| review(&[("a/jar.go", &base)], &[("a/jar.go", text)]);
    let Some(same) = head(&with(COMMENTS, &CODE.replace("cookies--", "cookies -= 1"))) else { return };
    assert!(same.models.is_empty() && same.findings.is_empty() && same.gaps.is_empty());
    let wrong = head(&with(&COMMENTS.replace("<= 2", "<= 1"), CODE)).unwrap();
    assert_eq!(results(&wrong), [("a/jar.go", "fails")]);
    let (severity, message) = only(&wrong);
    assert!(severity == Severity::High && message.contains("the rule \"few\" fails. It held before this change.") && message.ends_with("To see it: `qedo check --model Jar a/jar.go`"), "{message}");
    assert_eq!(wrong.findings[0].location.range.start_line, 3);
    let mistake = head(&with(&COMMENTS.replace("<= 2", "<= crumbs"), CODE)).unwrap();
    assert_eq!(mistake.findings[0].location.range.start_line, 9);
    assert!(only(&mistake).1.contains("has a mistake: unknown variable crumbs. Qedo could check it before"), "{}", only(&mistake).1);
    let renamed = head(&with(COMMENTS, &CODE.replace("Take", "Grab"))).unwrap();
    assert_eq!(broken(&renamed)[0].0, "a/jar.go:5");
}

#[test]
fn a_model_in_comments_of_two_files() {
    let (vars, rules) = COMMENTS.split_once("// @qedo.action").unwrap();
    let root = format!("package jar\n\n{}\ntype Jar struct{{}}\n", vars.replace("Jar Jar\n", "Jar Jar\n// @qedo.include part.go\n"));
    let part = |method: &str| format!("package jar\n\n// @qedo.part Jar\n// @qedo.action{rules}\nfunc (j *Jar) {method}() {{}}\n");
    let Some(moved) = review(&[("jar.go", &root), ("part.go", &part("Take"))], &[("jar.go", &root), ("part.go", &part("Grab"))]) else { return };
    assert_eq!(broken(&moved)[0].0, "part.go:4");
    assert_eq!(moved.findings[0].location.snippet, "// @qedo.action take Take");
    // The part is gone, and with it a part of the model.
    let gone = review(&[("jar.go", &root), ("part.go", &part("Take"))], &[("jar.go", &root)]).unwrap();
    assert_eq!(results(&gone), [("jar.go", "mistake")]);
}

#[test]
fn what_can_concern_models() {
    let root = checkout(&[("a.go", "package a\n"), ("b.go", "package b\n// @qedo.model B\n"), ("b.txt", "// @qedo.model B\n")]);
    let edits = |path: &str| edits_models(root.path(), &[path.to_owned()], |_| None);
    for path in ["x.qed", "x.attach.yaml", "x.attach.yml", "b.go"] {
        assert!(edits(path), "{path}");
    }
    for path in ["a.go", "b.txt", "gone.go", "x.yaml", "go"] {
        assert!(!edits(path), "{path}");
    }
    // Only the code around the comments is new.
    let since = |old: &str| edits_models(root.path(), &["b.go".into()], |_| Some(old.into()));
    assert!(!since("package c\n\n\t// @qedo.model B\nfunc f() {}\n"));
    assert!(since("package b\n// @qedo.model C\n"));
    assert!(is_code("a/b.kt") && !is_code("a.tsx"));
}

/// The parser of Qedo does not know all of a language.
#[test]
fn code_that_qedo_cannot_parse() {
    let model = LINKED.replace("jar.go", "jar.kt");
    let code = "class Jar {\n    var cookies = 2\n    fun take() {}\n    fun look() {}\n}\n";
    let new = format!("{code}\nfun f(a: Any) = when (a) {{\n    is String if a.length > 1 -> 1\n    else -> 2\n}}\n");
    let Some(review) = review(&[("jar.qed", &model), ("jar.kt", code)], &[("jar.qed", &model), ("jar.kt", &new)]) else { return };
    assert!(review.findings.is_empty(), "{review:?}");
    assert_eq!(review.gaps.iter().map(|gap| gap.detail.as_str()).collect::<Vec<_>>(), ["Qedo cannot parse code that belongs to \"Jar\" in jar.qed, so some of its links were not checked."]);
}

/// Each finding: its place, and whether it is about one action or all.
fn places_of(base: &[(&str, &str)], head: &[(&str, &str)]) -> Option<Vec<String>> {
    let review = review(base, head)?;
    let findings = review.findings.iter().map(|finding| {
        assert_eq!(finding.source.rule_id.as_deref(), Some(BROKEN), "{finding:?}");
        format!("{}:{} {}", finding.location.path, finding.location.range.start_line, finding.title)
    });
    Some(findings.chain(review.gaps.iter().map(|gap| format!("gap: {}", gap.detail))).collect())
}

#[test]
fn links_that_are_said_elsewhere() {
    let plain = LINKED.replace("@location(\"jar.go\")\n", "");
    let renamed = CODE.replace("Take", "Grab");
    let base = [("jar.qed", plain.as_str()), ("jar.go", CODE), ("jar.attach.yaml", MAPPING)];
    let line = MAPPING.replace("action.take: Take\n", "");
    // Taken out of the mapping, and in the model now instead of there.
    let Some(removed) = places_of(&base, &[("jar.qed", &plain), ("jar.go", &renamed), ("jar.attach.yaml", &line)]) else { return };
    assert!(removed.is_empty(), "{removed:?}");
    let own = places_of(&base, &[("jar.qed", LINKED), ("jar.go", CODE), ("jar.attach.yaml", MAPPING)]).unwrap();
    assert!(own.is_empty(), "{own:?}");
    let both = places_of(&base, &[("jar.qed", LINKED), ("jar.go", &renamed), ("jar.attach.yaml", &line)]).unwrap();
    assert_eq!(both[0], "jar.qed:4 Model \"Jar\" has lost the code of take");
    // The file that is left is for no model.
    assert!(both.len() == 2 && both[1].starts_with("gap: Qedo has a problem with jar.attach.yaml: no model fits"), "{both:?}");
    // Said in another place, and lost.
    let lost = |file: &str| [format!("{file} Model \"Jar\" has lost the code of take")];
    assert_eq!(places_of(&base, &[("jar.qed", LINKED), ("jar.go", &renamed)]).unwrap(), lost("jar.qed:4"));
    assert_eq!(places_of(&[("jar.qed", LINKED), ("jar.go", CODE)], &[("jar.qed", &plain), ("jar.go", &renamed), ("jar.attach.yaml", MAPPING)]).unwrap(), lost("jar.qed:3"));
    assert_eq!(places_of(&base, &[("jar.qed", &plain), ("jar.go", &renamed), ("go.attach.yaml", MAPPING)]).unwrap(), lost("jar.qed:3"));
    let base = [("a/jar.qed", plain.as_str()), ("a/jar.go", CODE), ("a/jar.attach.yaml", MAPPING)];
    assert_eq!(places_of(&base, &[("b/jar.qed", &plain), ("b/jar.go", &renamed), ("b/jar.attach.yaml", MAPPING)]).unwrap(), lost("b/jar.qed:3"));
    let other = MAPPING.replace("model: Jar", "model: Jra");
    let moved = places_of(&base, &[("b/jar.qed", &plain), ("b/jar.go", CODE), ("b/jar.attach.yaml", &other)]).unwrap();
    assert_eq!(moved, ["b/jar.qed:1 Model \"Jar\" has lost its code"]);
    // One of two languages.
    let rust = "struct Jar;\nimpl Jar {\n    fn take(&self) {}\n    fn look(&self) {}\n}\n";
    let two = MAPPING.replace("jar.go", "jar.rs").replace("Take", "take").replace("Look", "look");
    let base = [("jar.qed", plain.as_str()), ("jar.go", CODE), ("jar.attach.yaml", MAPPING), ("jar.rs", rust), ("rust.attach.yaml", &two)];
    let mut head = base;
    head[1].1 = &renamed;
    assert_eq!(places_of(&base, &head).unwrap(), lost("jar.qed:3"));
}

#[test]
fn copies_and_other_models() {
    let other = "@location(\"box.go\")\nmodel \"Box\"\nvar lids: 0..1 = 0\naction open:\n    lids = 1 - lids\n";
    let Some(replaced) = places_of(&[("jar.qed", LINKED), ("jar.go", CODE)], &[("jar.qed", other), ("jar.go", CODE), ("box.go", "package jar\n\ntype Box struct{}\n")]) else { return };
    assert!(replaced.is_empty(), "{replaced:?}");
    let copied = places_of(&[("a/jar.qed", LINKED), ("a/jar.go", CODE)], &[("b/jar.qed", LINKED), ("c/jar.qed", LINKED), ("c/jar.go", CODE)]).unwrap();
    assert!(copied.is_empty(), "{copied:?}");
    // A new name that the code does not have.
    let named = places_of(&[("jar.qed", LINKED), ("jar.go", CODE)], &[("jar.qed", &LINKED.replace("\"Jar\"", "\"Box\"")), ("jar.go", CODE)]).unwrap();
    assert_eq!(named, ["jar.qed:7 Model \"Box\" has lost the code of look"]);
}

#[test]
fn syntax_that_hides_no_other_loss() {
    let kotlin = |method: &str| format!("class {} {{\n    fun {method}() {{}}\n}}\n", if method == "look" { "Look" } else { "Take" });
    let new = format!("{}\nfun f(a: Any) = when (a) {{\n    is String if a.length > 1 -> 1\n    else -> 2\n}}\n", kotlin("look"));
    let model = |name: &str| format!("model \"{name}\"\nvar x: 0..1 = 0\n@location(\"look.kt\")\n@bind(\"Look.look\")\naction look:\n    x = 1 - x\n@location(\"take.kt\")\n@bind(\"Take.take\")\naction take:\n    x = 1 - x\n");
    let model = model("cannot parse attachment source");
    let base = [("jar.qed", model.as_str()), ("look.kt", &kotlin("look")), ("take.kt", &kotlin("take"))];
    let Some(before) = review(&base, &base) else { return };
    assert!(before.findings.is_empty());
    let grab = kotlin("grab");
    let found = places_of(&base, &[("jar.qed", &model), ("look.kt", &new), ("take.kt", &grab)]).unwrap();
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found[0].ends_with("has lost the code of take") && found[1].starts_with("gap: Qedo cannot parse"), "{found:?}");
}

#[test]
fn old_problems_and_hidden_letters() {
    let part = "package jar\n\n// @qedo.part Gone\nvar x = 1\n";
    let Some(old) = places_of(&[("jar.go", part)], &[("jar.go", &part.replace("\n\n", "\n\n\n").replace("= 1", "= 2"))]) else { return };
    assert!(old.is_empty(), "{old:?}");
    let new = places_of(&[("jar.go", "package jar\n")], &[("jar.go", part)]).unwrap();
    assert!(new[0].starts_with("gap: Qedo has a problem with jar.go: line 3: the part Gone has no model"), "{new:?}");
    // One mistake is told once.
    let plain = LINKED.replace("@location(\"jar.go\")\n", "");
    let base = [("jar.qed", plain.as_str()), ("jar.go", CODE), ("jar.attach.yaml", MAPPING)];
    let other = MAPPING.replace("model: Jar", "model: Jra");
    assert_eq!(places_of(&base, &[base[0], base[1], ("jar.attach.yaml", &other)]).unwrap(), ["jar.qed:1 Model \"Jar\" has lost its code"]);
    let name = "x\n# H.qed";
    let strange = review(&[(name, LINKED), ("jar.go", CODE)], &[(name, LINKED), ("jar.go", &CODE.replace("Take", "Grab"))]).unwrap();
    assert!(strange.findings[0].message.contains("in x # H.qed belongs"), "{strange:?}");
    // The lines of the text that Qedo makes are not those of the code.
    let comments = format!("package jar\n\n{}type Jar struct{{}}\n", COMMENTS.replace("// @qedo.done cookies == 0\n", ""));
    let stuck = review(&[], &[("jar.go", &comments)]).unwrap();
    assert!(stuck.findings[0].message.contains("take waits for 'cookies > 0'") && !stuck.findings[0].message.contains("(line"), "{stuck:?}");
}

#[test]
fn models_that_moved_together() {
    let renamed = CODE.replace("Take", "Grab");
    let base = [("s/a/jar.qed", LINKED), ("s/a/jar.go", CODE), ("s/b/jar.qed", LINKED), ("s/b/jar.go", CODE)];
    let head = [("t/a/jar.qed", LINKED), ("t/a/jar.go", &renamed), ("t/b/jar.qed", LINKED), ("t/b/jar.go", CODE)];
    let Some(one) = places_of(&base, &head) else { return };
    assert_eq!(one, ["t/a/jar.qed:4 Model \"Jar\" has lost the code of take"]);
    // Also if both have new rules.
    let new = |name: &str| format!("{LINKED}expect \"{name}\": always cookies >= 0\n");
    let (a, b) = (new("a"), new("b"));
    let head = [("t/b/jar.qed", b.as_str()), ("t/b/jar.go", &renamed), ("t/a/jar.qed", &a), ("t/a/jar.go", &renamed)];
    assert_eq!(places_of(&base, &head).unwrap(), ["t/a/jar.qed:4 Model \"Jar\" has lost the code of take", "t/b/jar.qed:4 Model \"Jar\" has lost the code of take"]);
    // A new name for the model and for one action.
    let bound = LINKED.replace("model ", "@bind(\"Jar\")\nmodel ");
    let other = bound.replace("\"Jar\"\nvar", "\"Cookie jar\"\nvar").replace("action look", "action see");
    assert_ne!(bound, other);
    let named = places_of(&[("jar.qed", &bound), ("jar.go", CODE)], &[("jar.qed", &other), ("jar.go", &renamed)]).unwrap();
    assert_eq!(named, ["jar.qed:5 Model \"Cookie jar\" has lost the code of take"]);
}

#[test]
fn many_equal_models_that_moved() {
    let models: String = (0..3000).map(|_| "model \"M\"\nvar x: 0..1 = 0\naction a:\n    x = 1 - x\n\n").collect();
    let start = Instant::now();
    if review(&[("a/one.qed", &models), ("a/two.qed", &models), ("a.go", CODE)], &[("b/one.qed", &models), ("b/two.qed", &models), ("a.go", CODE)]).is_some() {
        assert!(start.elapsed() < Duration::from_secs(40), "{:?}", start.elapsed());
    }
}

#[test]
fn mapping_files_of_other_models() {
    let plain = LINKED.replace("@location(\"jar.go\")\n", "");
    let old = MAPPING.replace("model: Jar", "model: Other");
    let base = [("a/jar.qed", plain.as_str()), ("a/jar.go", CODE), ("a/jar.attach.yaml", MAPPING), ("c/jar.attach.yaml", &old)];
    let Some(removed) = places_of(&base, &[("b/jar.qed", &plain), ("b/jar.go", CODE), base[3]]) else { return };
    assert!(removed.is_empty(), "{removed:?}");
    let wrong = MAPPING.replace("model: Jar", "model: Jra");
    let review = review(&base, &[("m/jar.qed", &plain), ("m/jar.go", CODE), ("m/jar.attach.yaml", &wrong), base[3]]).unwrap();
    assert!(review.findings.len() == 1 && review.gaps.is_empty() && review.findings[0].message.contains("as m/jar.attach.yaml says"), "{review:?}");
    // A new model takes the mapping of another one.
    let base = [("models/jar.qed", plain.as_str()), ("models/jar.go", CODE), ("jar.go", CODE), ("jar.attach.yaml", MAPPING)];
    let taken = places_of(&base, &[base[0], base[1], base[2], base[3], ("jar.qed", &plain)]).unwrap();
    assert_eq!(taken, ["models/jar.qed:1 Model \"Jar\" has lost its code"]);
}

#[test]
fn comments_that_are_not_seen() {
    let model = "// @qedo.model Jar Jar\n// @qedo.var cookies: 0..2 = 2\n// @qedo.action take take\n// @qedo.enabled cookies > 0\n// @qedo.ensures cookies == old(cookies) - 1\n";
    let new = "fun f(a: Any) = when (a) {\n    is String if a.length > 1 -> 1\n    else -> 2\n}\n";
    let code = |more: &str, done: &str| format!("package jar\n\n{model}class Jar {{\n    fun take() {{}}\n}}\n{more}// @qedo.done cookies == {done}\n");
    let Some(cut) = places_of(&[("jar.kt", &code("", "0"))], &[("jar.kt", &code(new, "0"))]) else { return };
    assert!(cut.len() == 1 && cut[0].starts_with("gap: Qedo has a problem with jar.kt"), "{cut:?}");
    // It was so before, and the model is another one.
    let edited = code(new, "0").replace("0..2 = 2", "0..2 = 1");
    let still = places_of(&[("jar.kt", &code(new, "0"))], &[("jar.kt", &edited)]).unwrap();
    assert!(still.len() == 1 && still[0].starts_with("gap: \"Jar\" in jar.kt was not checked"), "{still:?}");
    // Before, Qedo did not see that nothing says when it may stop.
    let before = review(&[("jar.kt", &code(new, "0"))], &[("jar.kt", &code("", "1"))]).unwrap();
    assert!(before.findings.len() == 1 && !before.findings[0].message.contains("It held before"), "{before:?}");
    // The part in the other file.
    let part = |more: &str| format!("package jar\n{more}\n// @qedo.part Jar\n// @qedo.done cookies == 0\nval x = 1\n");
    let root = format!("package jar\n\n{model}class Jar {{\n    fun take() {{}}\n}}\n");
    let parts = places_of(&[("jar.kt", &root), ("part.kt", &part(""))], &[("jar.kt", &root), ("part.kt", &part(new))]).unwrap();
    assert!(parts.len() == 1 && parts[0].starts_with("gap: Qedo has a problem with part.kt"), "{parts:?}");
}

#[test]
fn models_of_several_files() {
    let model = COMMENTS.replace("// @qedo.done cookies == 0\n", "");
    let jar = |done: &str| format!("package jar\n\n{model}{done}type Jar struct{{}}\n\n// @qedo.part Box\n// @qedo.invariant \"few\": lids < 1\nvar x = 1\n");
    let boxes = "package jar\n\n// @qedo.model Box\n// @qedo.var lids: 0..1 = 1\n// @qedo.action open\n// @qedo.ensures lids == 1 - old(lids)\ntype Box struct{}\n";
    let Some(review) = review(&[], &[("jar.go", &jar("")), ("box.go", boxes)]) else { return };
    let of = |name: &str| &review.findings.iter().find(|finding| finding.title.contains(name)).unwrap().message;
    // A part of another model in its file makes it no module.
    assert!(of("\"Jar\"").contains("no deadlock") && of("\"Jar\"").contains("`qedo check --model Jar jar.go`"));
    assert!(of("\"Box\"").contains("`qedo check --model Box .`"));
}

#[test]
fn folders_that_qedo_leaves_out() {
    let code = |most: &str| format!("package jar\n\n{COMMENTS}// @qedo.invariant \"less\": cookies < {most}\ntype Jar struct{{}}\n");
    let old = "package jar\n\n// @qedo.model Old\n// @qedo.var x: 0..1 = 1\n// @qedo.action go\n// @qedo.ensures x == 1 - old(x)\n// @qedo.invariant \"no\": x < 1\n";
    let base = [("in/build/x/out/jar.go", code("9")), ("in/build/old.go", old.to_owned())];
    let base: Vec<_> = base.iter().map(|(file, text)| (*file, text.as_str())).collect();
    let new = code("2");
    let Some(review) = review(&base, &[("in/build/x/out/jar.go", &new), base[1]]) else { return };
    assert!(review.gaps.is_empty() && review.findings.len() == 1 && review.findings[0].title.contains("the rule \"less\" fails"), "{review:?}");
    assert_eq!(left_out("a/build/x/out/y.go").collect::<Vec<_>>(), ["a/build", "a/build/x/out"]);
    assert_eq!(left_out("a/build.go").count(), 0);
}

#[test]
fn problems_that_were_there_before() {
    let part = |names: &[&str]| format!("package jar\n{}", names.iter().map(|name| format!("\n// @qedo.part {name}\nvar x{name} = 1\n")).collect::<String>());
    let Some(renamed) = places_of(&[("a.go", &part(&["P1"]))], &[("b.go", &part(&["P1"]))]) else { return };
    assert!(renamed.is_empty(), "{renamed:?}");
    let more = places_of(&[("a.go", &part(&["P1"]))], &[("a.go", &part(&["P2", "P1"]))]).unwrap();
    assert!(more.len() == 1 && more[0].contains("the part P2"), "{more:?}");
}
