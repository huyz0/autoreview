#!/usr/bin/env python3
"""Prove, without a model, that autoreview can run the tests of a project.

Takes the cases of shipped-tests.yaml, or all valid ones of shipped_tests.py. For each, `autoreview diff --execute
repro` reviews the change that brings the bug in, with a program in the place
of the model's: it reports the bug, and as the test it "writes" the one that
the fix shipped. That test is known to fail on the head and to pass on the
base, so any other result is a fault or a limit of autoreview, and no real
model could do better in this project.

The other test files of the fix are in both trees, since the shipped test can
need them, and the file with the test is in neither. In Rust, removing it can
break the build. So there and in TypeScript it stays as it was before the fix, and
the shipped test is added as autoreview tells a model to: in a new file, or as a module of
its own. Whether it then still shows the bug is checked first, without autoreview.
"""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

import yaml

sys.path.insert(0, str(Path(__file__).parent))
from assisted import REPORT_LINE, append_record, git  # noqa: E402
from execution import execution_gaps, write_config  # noqa: E402
from shipped_tests import (  # noqa: E402
    FAILURES, INSTALL, JS, LANGUAGES, RUN, Sandbox, checkout, clone, files_of, message, read, run, rust_toolchain, show, sides, split_lines, tree, with_entries,
)

# What a test in Rust or TypeScript is called when it is added. Its own name can
# be a part of another's, and all that match are run. A title can also have
# characters that autoreview takes from no model.
ADDED = "autoreview_repro_shipped"
JS_TEST = r"\b(?:it|test)(?:\.\w+)*\(\s*"

# Not the project's Python, which could run anything: see `review`.
STAND_IN = f"#!{sys.executable} -I" + r'''
import json, os, sys
if "--version" in sys.argv:
    print("2.1.0 (stand-in)")
    sys.exit(0)
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "answers.json")) as file:
    answers = json.load(file)
system = sys.argv[sys.argv.index("--append-system-prompt") + 1] if "--append-system-prompt" in sys.argv else ""
prompt = sys.stdin.read()
if "Write the smallest automated test" in prompt:
    body = answers["test"]
elif "Does this failure demonstrate" in prompt:
    body = {"demonstrates": True, "at_location": True, "reason": "the shipped test"}
elif "skeptical verifier" in prompt:
    body = {"keep": True, "reason": "real"}
elif "# Correctness review" in system:
    body = {"findings": [answers["finding"]]}
else:
    body = {"findings": []}
print(json.dumps({"type": "result", "subtype": "success", "result": "```json\n" + json.dumps(body) + "\n```",
                  "total_cost_usd": 0.0, "usage": {"input_tokens": 1, "output_tokens": 1}}))
'''


def find_test(repo, record):
    """(file, name) of a test that shows the bug, or None. For Go and Python, the
    name is the one for the test command, for Rust that of the function, and for
    TypeScript the title as it is in the code."""
    suffix = LANGUAGES[record["language"]]
    code = {path: show(repo, record["commit"], path) for kind, path in record["tests"] if kind != "D" and path.endswith(suffix)}
    found = (FIND[record["language"]](code, *shown.split("::", 1)) for shown in record["shows"])
    return next((test for test in found if test), None)


def find_go(code, package, test):
    name = test.split("/")[0]
    return next(((path, name) for path, text in code.items()
                 if str(Path(path).parent) == package and re.search(rf"^func {name}\(", text, re.M)), None)


def find_python(code, module, test):
    for path in code:
        start = path.removesuffix(".py").replace("/", ".")
        if module == start or module.startswith(start + "."):
            classes = module[len(start) + 1:].split(".") if module != start else []
            return path, "::".join([*classes, test.split("[")[0]])
    return None


def find_rust(code, root, test):
    # rstest and others make a module of the function, with a test for each case.
    name = re.sub(r"(::case_\w+)+$", "", test).split("::")[-1]
    found = [path for path, text in code.items()
             if Path(path).is_relative_to(Path(root).parent) and len(re.findall(rf"\bfn {name}\b", text)) == 1]
    found = [root] if root in found else found
    return (found[0], name) if len(found) == 1 else None


def find_js(code, path, test):
    # `test` has the titles of the groups that it is in before its own.
    titles = [match[2] for match in re.finditer(JS_TEST + r"""(['"`])((?:(?!\1)[^\\\n$])+)\1""", code.get(path, ""))]
    found = [title for title in titles if f" {test}".endswith(f" {title}")]
    return (path, found[0]) if len(found) == 1 else None


FIND = {"Go": find_go, "Python": find_python, "Rust": find_rust, JS: find_js}


def js_answer(repo, record, target, title):
    """As `rust_answer`, in a new file next to the shipped one."""
    code = re.sub(JS_TEST + rf"""(['"`]){re.escape(title)}\1""", lambda match: match[0].replace(title, ADDED), show(repo, record["commit"], target))
    name = re.sub(r"((\.(test|spec))?\.[cm]?[jt]sx?)$", r".autoreview\1", Path(target).name)
    return {"file": str(Path(target).with_name(name)), "mode": "create", "name": ADDED, "code": code}


def rust_answer(repo, record, target, function):
    """The answer of a model that writes the shipped test, for a project where
    `target` is as it was, or empty if it is new."""
    code = re.sub(rf"\bfn {function}\b", f"fn {ADDED}", show(repo, record["commit"], target))
    if Path(target).parent.name == "tests" and any(shown.startswith(f"{target}::") for shown in record["shows"]):
        return {"file": str(Path(target).with_name(f"{ADDED}.rs")), "mode": "create", "name": ADDED, "code": code}
    if git(repo, "ls-tree", record["parent"], "--", target):
        code = f"#[cfg(test)]\nmod autoreview_repro {{\n{code}\n}}\n"
    return {"file": target, "mode": "append", "name": ADDED, "code": code}


def project_with_target(repo, record, target, project):
    """As `make_project`, with `target` as it was, or empty if it is new."""
    others = [path for _, path in record["tests"] if path != target]
    start = tree(repo, record["parent"], record["commit"], others) if others else record["parent"]
    if not git(repo, "ls-tree", record["parent"], "--", target):
        # Another file can declare it as a module.
        empty = git(repo, "hash-object", "-w", "/dev/null")
        start = with_entries(repo, start, f"100644 blob {empty}\t{target}\n")
    return two_commits(repo, sides(repo, record, start), project)


def shows_bug(repo, commits, language, answer, sandbox):
    """(whether the added test passes on the base and fails on the head, output),
    in `sandbox`."""
    results, text = [], ""
    for commit in commits:
        # Git places the test. A test that ran before can have left links to files of ours.
        code = answer["code"]
        if answer["mode"] == "append":
            code = f"{show(repo, commit, answer['file'])}\n{code}"
        blob = run(["git", "hash-object", "-w", "--stdin"], repo, given=code.encode("utf-8")).decode().strip()
        checkout(repo, with_entries(repo, commit, f"100644 blob {blob}\t{answer['file']}\n"), sandbox.directory)
        # Both commits have the same manifests, and what isn't tracked stays.
        problem = None if results else INSTALL[language](sandbox, [answer["file"]])
        if problem:
            return False, problem
        found, output, _ = RUN[language](sandbox, [answer["file"]], only=answer["name"])
        results.append(set(found.values()))
        text += output[-1500:]
    shutil.rmtree(sandbox.directory)
    # Of a test with parameters, one case is enough.
    return results[0] == {True} and False in results[1], text


def changed_line(project, base, head, source):
    """(path, number, text) of the first line that the head changes."""
    for path in source:
        lines = split_lines(show(project, head, path))
        hunks = git(project, "diff", "--no-ext-diff", "--unified=0", base, head, "--", path)
        for start, count in re.findall(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@", hunks, re.M):
            # A hunk that only deletes names the line before it, which can be empty.
            first = max(int(start), 1)
            for number, line in enumerate(lines[first - 1:first + int(count or 1) + 4], first):
                if line.strip():
                    return path, number, line.rstrip("\r\n")
    return None


def make_project(repo, record, target, project):
    """A repository in `project` with the fix, then the bug. Returns both commits."""
    others = [path for _, path in record["tests"] if path != target]
    with_tests = tree(repo, record["parent"], record["commit"], others) if others else record["parent"]
    # Taken from the tree of a commit without it: the empty one.
    empty = git(repo, "hash-object", "-t", "tree", "-w", "/dev/null")
    return two_commits(repo, sides(repo, record, tree(repo, with_tests, empty, [target])), project)


def two_commits(repo, trees, project):
    """A repository in `project` with only the two trees of `repo`, one after the
    other. Returns both commits."""
    # The same commits each time, as the prompts name them.
    who = {f"GIT_{role}_{key}": value for role in ("AUTHOR", "COMMITTER")
           for key, value in (("NAME", "corpus"), ("EMAIL", "corpus@example.invalid"), ("DATE", "2026-01-01T00:00:00Z"))}

    def commit(*args):
        return run(["git", "commit-tree", *args], repo, {**os.environ, **who}).decode().strip()

    base = commit(trees[0], "-m", "Snapshot")
    head = commit(trees[1], "-p", base, "-m", "Update")
    project.mkdir()
    git(project, "init", "--quiet")
    reference = f"refs/corpus/{head}"
    git(repo, "update-ref", reference, head)
    git(project, "fetch", "--quiet", str(repo.resolve()), reference)
    git(repo, "update-ref", "-d", reference)
    git(project, "checkout", "--quiet", "--detach", head)
    return base, head


def write_programs(directory, claude):
    """The program `claude` in the place of the model's, a linter that only fails,
    as the real one loads plugins and settings that the project names, and a
    `cargo` that fails where autoreview starts it without a sandbox: `cargo
    clippy` runs programs of the project."""
    directory.mkdir()
    (directory / "claude").write_text(claude, encoding="utf-8")
    (directory / "claude").chmod(0o755)
    (directory / "golangci-lint").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    (directory / "golangci-lint").chmod(0o755)
    # autoreview sets the variable only for tests, which it runs in its sandbox.
    toolchain = next(iter(rust_toolchain()), "/usr")
    cargo = f"#!/bin/sh\n[ -n \"$CARGO_TARGET_DIR\" ] && exec '{toolchain}/bin/cargo' \"$@\"\nexit 1\n"
    (directory / "cargo").write_text(cargo, encoding="utf-8")
    (directory / "cargo").chmod(0o755)


class Interrupted(Exception):
    """autoreview was killed, so there is no result."""


def host_path(programs, path):
    """Our `programs` first. Rust comes from the toolchain that validated the case,
    not from one that the project asks rustup for."""
    return ":".join([str(programs), *(f"{toolchain}/bin" for toolchain in rust_toolchain()), path])


def review(args, project, commits, caches, options, timeout=3600, settings=None):
    """The report (None if there is none) and the output of autoreview, which runs
    without the variables of this shell.

    It starts git, go and others outside of a sandbox, so nothing that the project
    installed may be on its PATH, or be taken for a Go toolchain that go.mod asks
    for. autoreview finds the project's `.venv` itself. `settings` are more of its
    settings for running tests."""
    scratch = project.parent
    config_home = write_config({"network": False, "readablePaths": [f"{caches}/go/pkg/mod", f"{caches}/cargo"], **(settings or {})})
    env = {"HOME": os.environ["HOME"], "LANG": "C.UTF-8", "PATH": host_path(scratch / "bin", args.path),
           "XDG_CONFIG_HOME": config_home, "XDG_CACHE_HOME": f"{scratch}/cache", "GOPATH": f"{caches}/go",
           "GOTOOLCHAIN": "local", "CARGO_HOME": f"{caches}/cargo"}
    command = [args.autoreview, "diff", "--base", commits[0], "--head", commits[1], "--aspects", "correctness", "--no-finding-details"]
    done = subprocess.run(command + options, cwd=project, env=env, text=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=timeout)
    shutil.rmtree(config_home)
    if done.returncode < 0:
        raise Interrupted(f"autoreview was ended by signal {-done.returncode}")
    match = REPORT_LINE.search(done.stdout)
    return json.loads(Path(match[1]).read_text(encoding="utf-8")) if match else None, done.stdout


def outcome(report, output):
    """What became of the test: `works` if it failed on the head and passed on the base."""
    tested = [finding["meta"]["reproduction"] for finding in report["findings"] if (finding.get("meta") or {}).get("reproduction")]
    if len(tested) != 1:
        return {"outcome": "the bug was not tested", "detail": json.dumps(execution_gaps(report)) + output[-1500:]}
    run = tested[0]
    head, base = ((run.get(side) or {}).get("outcome") for side in ("head", "base"))
    if (head, base) == ("failed", "passed"):
        return {"outcome": "works"}
    return {"outcome": f"{run['status']}: head {head}, base {base}",
            "detail": f"{run.get('reason')}\n{(run.get('head') or {}).get('excerpt') or ''}"[-3000:]}


class NotReady(Exception):
    """Why autoreview can't be asked about a case, and the details."""


def ready(repo, record, found, scratch, caches):
    """(project, commits, finding, test): the project in `scratch` and the two answers
    of the stand-in. Raises NotReady."""
    (target, name), project, language = found, scratch / "project", record["language"]
    add = {"Rust": rust_answer, JS: js_answer}.get(language)
    commits = (project_with_target if add else make_project)(repo, record, target, project)
    line = changed_line(project, *commits, record["source"])
    if not line:
        raise NotReady("no line to report", "")
    problem = INSTALL[language](Sandbox(project, caches), [target])
    if problem:
        raise NotReady("can't be installed", problem)
    # They can name programs to start and a place to push to. Installing can write them too.
    if os.path.lexists(project / ".autoreview"):
        raise NotReady("brings its own settings for autoreview", "")
    test = {"file": target, "mode": "create", "name": name, "code": show(repo, record["commit"], target)}
    if add:
        test = add(repo, record, target, name)
        shown, output = shows_bug(repo, commits, language, test, Sandbox(scratch / "check/project", caches))
        if not shown:
            raise NotReady("the added test doesn't show the bug", output)
    path, number, text = line
    finding = {"category": "correctness", "severity": "high", "confidence": 0.7, "title": "The bug", "message": "The bug.",
               "location": {"path": path, "range": {"startLine": number, "endLine": number}, "snippet": text}}
    return project, commits, finding, {"skip": False, "reason": "the shipped test", **test}


def prove(args, record):
    repo = clone(args.workdir, record["repo"], args.depth, record["commit"])
    if "source" not in record:
        record = files_of(repo, record)
    result = {key: record[key] for key in ("repo", "language", "split", "commit")}
    found = find_test(repo, record)
    if not found:
        return {**result, "outcome": "no single test to run"}
    result["test"] = "::".join(found)
    caches = args.workdir.resolve() / "caches" / record["repo"].replace("/", "__")
    with tempfile.TemporaryDirectory(dir=args.workdir) as scratch:
        scratch = Path(scratch).resolve()
        try:
            project, commits, finding, test = ready(repo, record, found, scratch, caches)
        except NotReady as error:
            return {**result, "outcome": error.args[0], "detail": error.args[1][-3000:]}
        write_programs(scratch / "bin", STAND_IN)
        (scratch / "bin" / "answers.json").write_text(json.dumps({"finding": finding, "test": test}), encoding="utf-8")
        report, output = review(args, project, commits, caches, ["--tier", "standard", "--execute", "repro"])
        if not report:
            return {**result, "outcome": "autoreview failed", "detail": output[-1500:]}
    return {**result, **outcome(report, output)}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--workdir", type=Path, required=True, help="that of shipped_tests.py")
    parser.add_argument("--cases", type=Path, required=True, help="shipped-tests.yaml, or what `shipped_tests.py validate` wrote")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--autoreview", default="autoreview")
    parser.add_argument("--path", default=os.environ["PATH"], help="the PATH that autoreview gets")
    parser.add_argument("--depth", type=int, default=400)
    args = parser.parse_args()
    args.autoreview = str(Path(shutil.which(args.autoreview) or args.autoreview).resolve())
    done = {(row["repo"], row["commit"]) for row in read(args.out)}
    listed = args.cases.suffix == ".yaml"
    for record in yaml.safe_load(args.cases.read_text(encoding="utf-8"))["cases"] if listed else read(args.cases):
        if "reason" in record or (record["repo"], record["commit"]) in done:
            continue
        try:
            result = prove(args, record)
        except FAILURES as error:
            result = {**{key: record[key] for key in ("repo", "language", "split", "commit")}, "outcome": "can't be run", "detail": message(error)}
        append_record(args.out, result)
        print(f"{result['repo']} {result['commit'][:10]} {result.get('test', '')}: {result['outcome']}", flush=True)
    rows = read(args.out)
    for language in sorted({row["language"] for row in rows}):
        counts = Counter(row["outcome"] for row in rows if row["language"] == language)
        print(f"\n{language}: {counts['works']} of {sum(counts.values())} work")
        for outcome, count in counts.most_common():
            print(f"  {count:4d}  {outcome}")


if __name__ == "__main__":
    main()
