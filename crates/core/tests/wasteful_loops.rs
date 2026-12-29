//! Loops that take a whole processor while they wait, or time that grows with
//! the square of the data: the shapes that count, and those that look alike.

use autoreview_core::analyzers::ast_grep::run_ast_grep;

/// Lines of `source` that the rule reports.
fn reported_lines(rule: &str, filename: &str, source: &str) -> Vec<String> {
    let repo = tempfile::tempdir().unwrap();
    std::fs::write(repo.path().join(filename), source).unwrap();
    let findings = run_ast_grep(repo.path(), &[filename.to_string()], &[]).unwrap();
    let lines = source.lines().collect::<Vec<_>>();
    let mut found = findings
        .iter()
        .filter(|finding| {
            let id = finding.source.rule_id.as_deref();
            id.and_then(|id| id.strip_suffix(rule)).is_some_and(|language| language.ends_with('-'))
        })
        .map(|finding| finding.location.range.start_line as usize)
        .collect::<Vec<_>>();
    found.sort_unstable();
    found.iter().map(|line| lines[line - 1].trim().to_string()).collect()
}

struct Rule {
    name: &'static str,
    filename: &'static str,
    /// What stands before and after the examples.
    around: (&'static str, &'static str),
}

/// All examples of `bad`, by their first line, and none of `good` must be reported.
fn check(rule: &Rule, bad: &[&str], good: &[&str]) {
    let available = std::process::Command::new("ast-grep").arg("--version").output();
    if !available.is_ok_and(|output| output.status.success()) {
        eprintln!("skipping wasteful_loops: ast-grep not on PATH");
        return;
    }
    let (before, after) = rule.around;
    let reported = |examples: &[&str]| {
        let source = format!("{before}\n{}\n{after}\n", examples.join("\n"));
        reported_lines(rule.name, rule.filename, &source)
    };
    let first_lines = bad.iter().map(|text| text.lines().next().unwrap());
    assert_eq!(reported(bad), first_lines.collect::<Vec<_>>());
    assert_eq!(reported(good), Vec::<String>::new());
}

#[test]
fn java_loops_that_only_check() {
    let waiting = [
        "while (!done) {}",
        "while (!done);",
        "while (this.done == false) { /* wait * here */ }",
        "while (!done) { continue; }",
        "while (!done && !stopped) { }",
        "do {} while (!done);",
        "while (!future.isDone()) {}",
        "while (!pool.isTerminated()) {}",
        "while (worker.isAlive()) {}",
        "while (!flag.get()) {}",
        "while (this.flag.get() == false) {}",
        "while (!Thread.currentThread().isInterrupted()) {}",
        "while (!done) { ; }",
    ];
    let working = [
        "while (true) {}",
        "while (buffer.get() != 0) {}",
        "while (next.get()) {}",
        "while (System.nanoTime() < end) {}",
        "while (!done) { break; }",
        "while (i++ < n) {}",
        "while (a[--i] == null) {}",
        "while ((line = next) != null) {}",
        "while (iterator.next() != null) {}",
        "while (!latch.await(1, TimeUnit.SECONDS)) {}",
        "while (queue.poll().get() != null) {}",
        "while (futures.get(i) == null) {}",
        "while (!done) { Thread.onSpinWait(); }",
        "while (!done) { done = true; }",
        "do { done = check(); } while (!done);",
        "for (int i = 0; i < n; i++) {}",
    ];
    let around = ("class A { AtomicBoolean flag = make(buffer); Supplier<Boolean> next; void a(ByteBuffer buffer) {", "} }");
    check(&Rule { name: "busy-wait-loop", filename: "Sample.java", around }, &waiting, &working);
}

#[test]
fn kotlin_loops_that_only_check() {
    let waiting = [
        "while (!done) {}",
        "while (!done);",
        "while (job.isActive) { /* wait */ }",
        "while (!done) { continue }",
        "do {} while (!done)",
        "while (!future.isDone()) {}",
        "while (!flag.get()) {}",
        "while (this.flag.get() == false) {}",
        "while (!Thread.currentThread().isInterrupted()) {}",
        "while (!done) { ; }",
    ];
    let working = [
        "while (true) {}",
        "while (buffer.get() != 0) {}",
        "while (next.get()) {}",
        "while (System.nanoTime() < end) {}",
        "while (!done) { break; }",
        "while (i++ < n) {}",
        "while (--i > 0) {}",
        "while (iterator.next() != null) {}",
        "while (!latch.await(1, TimeUnit.SECONDS)) {}",
        "while (!done) { Thread.onSpinWait() }",
        "while (!done) done = check()",
        "while (!done) done = other",
        "do { done = check() } while (!done)",
    ];
    let around = ("class A(val next: Supplier<Boolean>) { val flag = AtomicBoolean(buffer); fun a(buffer: ByteBuffer) {", "} }");
    check(&Rule { name: "busy-wait-loop", filename: "Sample.kt", around }, &waiting, &working);
}

#[test]
fn web_loops_that_only_check() {
    let waiting = [
        "while (!done) {}",
        "while (!this.done);",
        "while (state.value !== READY) { /* wait */ }",
        "while (!done) { continue; }",
        "do {} while (!done);",
        "while (Atomics.load(view, 0) === 0) {}",
    ];
    let working = [
        "while (true) {}",
        "while (i--) {}",
        "while ((match = found) !== null) {}",
        "while ((total += step) < limit) {}",
        "while (queue.shift()) {}",
        "while (await poll()) {}",
        "while (new Reader(input).more) {}",
        "while (Date.now() < end) {}",
        "while (new Date() - start < 500);",
        "while (!done) { step(); }",
        "while (!done) { break; }",
        "do { step(); } while (!done);",
    ];
    for filename in ["sample.js", "sample.ts", "Sample.tsx"] {
        let around = ("async function a() {", "}");
        check(&Rule { name: "busy-wait-loop", filename, around }, &waiting, &working);
    }
}

#[test]
fn python_loops_that_only_check() {
    let waiting = [
        "while not done: pass",
        "while not self.done: continue",
        "while not started[0]: pass  # wait",
        "while worker.is_alive() or other.is_alive(): pass",
        "while not event.is_set(): pass",
        "while len(results) < 3: pass",
        "while not done:\n    # another thread sets it\n    pass",
    ];
    let working = [
        "while True: pass",
        "while queue.pop(): pass",
        "while (line := source): pass",
        "while time.time() < end: pass",
        "while not event.wait(1): pass",
        "while not done: time.sleep(1)",
        "while not done: ...",
        "while not done: step()",
    ];
    check(&Rule { name: "busy-wait-loop", filename: "sample.py", around: ("", "") }, &waiting, &working);
}

#[test]
fn python_queues_that_move_all_elements() {
    let slow = [
        "while queue: node = queue.pop(0); queue.extend(node.children)",
        "while len(queue) > 0: queue.append(queue.pop(0))",
        "while self.todo: node = self.todo.pop(0); self.todo += node.children",
        "while len(queue): node = queue.pop(0); queue.append(node)",
    ];
    let fine = [
        "while queue: node = queue.popleft(); queue.extend(node.children)",
        "while queue: node = queue.pop(); queue.extend(node.children)",
        "while words: word = words.pop(0); found.append(word)",
        "while queue: node = other.pop(0); queue.append(node)",
        "queue.append(queue.pop(0))",
        "while queue: queue.sort(); node = queue.pop(0); queue.extend(node.children)",
        "while queue: later(lambda: queue.pop(0)); queue.append(1)",
    ];
    let name = "front-removal-while-draining-list";
    check(&Rule { name, filename: "sample.py", around: ("", "") }, &slow, &fine);
}

#[test]
fn results_copied_in_each_reduce_step() {
    let slow = [
        "a = users.reduce((all, user) => ({ ...all, [user.id]: user }), {});",
        "a = users.reduce((all, user) => { return { ...all, ...user.tags }; }, {});",
        "a = users.reduce((all, user) => (user.ok ? [...all, user] : all), []);",
        "a = users?.reduce(function (all, user) { return [...all, user]; }, []);",
        "a = users.reduceRight((all, user) => [user, ...all], []);",
        "a = users.reduce((all, user) => ({ ...all, ...(user.ok ? { [user.id]: user } : {}) }), {});",
    ];
    let fine = [
        "a = users.reduce((all, user) => ({ ...all, total: all.total + user.n }), { total: 0 });",
        "a = users.reduce((all, user) => { all.push(...user.tags); return all; }, []);",
        "a = users.reduce((all, user) => ({ ...user, [all]: 1 }), {});",
        "a = users.reduce((all, user) => all.set(user.id, user.tags.map((tag) => [...all, tag])), all);",
        "a = users.map((all) => [...all, 1]);",
        "a = [...users, 1];",
        "a = sets.reduce((all, set) => new Set([...all].filter((x) => set.has(x))));",
        "a = users.reduce((all, user) => [...all].sort(user.order), []);",
        "a = users.reduce((all, user) => [...all, user].slice(-3), []);",
        "a = users.reduce((all, user) => ({ ...all, ...(user.ok && { ok: true }) }), {});",
    ];
    let name = "result-copied-per-reduce-step";
    for filename in ["sample.js", "sample.ts", "Sample.tsx"] {
        check(&Rule { name, filename, around: ("", "") }, &slow, &fine);
    }
    let typed = ["a = users.reduce<Users>((all: Users, user: User) => ({ ...all, [user.id]: user }), {} as Users);"];
    check(&Rule { name, filename: "sample.ts", around: ("", "") }, &typed, &[]);
}
