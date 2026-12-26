#!/usr/bin/env python3
"""Prove, without a model, that autoreview can run the tests of a project.

Takes the cases of shipped-tests.yaml, or all valid ones of shipped_tests.py. For each, `autoreview diff --execute
repro` reviews the change that brings the bug in, with a program in the place
of the model's: it reports the bug, and as the test it "writes" the one that
the fix shipped. That test is known to fail on the head and to pass on the
base, so any other result is a fault or a limit of autoreview, and no real
model could do better in this project.

The other test files of the fix are in both trees, since the shipped test can
need them, and the file with the test is in neither.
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
from shipped_tests import FAILURES, INSTALL, LANGUAGES, Sandbox, clone, files_of, message, read, show, sides, split_lines, tree  # noqa: E402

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
    """(file, name for the test command) of a test that shows the bug, or None."""
    suffix = LANGUAGES[record["language"]]
    files = [path for kind, path in record["tests"] if kind != "D" and path.endswith(suffix)]
    for shown in record["shows"]:
        if record["language"] == "Go":
            package, name = shown.split("::", 1)
            name = name.split("/")[0]
            for path in files:
                if str(Path(path).parent) == package and re.search(rf"^func {name}\(", show(repo, record["commit"], path), re.M):
                    return path, name
        else:
            module, name = shown.split("::", 1)
            for path in files:
                start = path.removesuffix(".py").replace("/", ".")
                if module == start or module.startswith(start + "."):
                    classes = module[len(start) + 1:].split(".") if module != start else []
                    return path, "::".join([*classes, name.split("[")[0]])
    return None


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
    ident = ["-c", "user.name=corpus", "-c", "user.email=corpus@example.invalid"]
    base = git(repo, *ident, "commit-tree", trees[0], "-m", "Snapshot")
    head = git(repo, *ident, "commit-tree", trees[1], "-p", base, "-m", "Update")
    project.mkdir()
    git(project, "init", "--quiet")
    reference = f"refs/corpus/{head}"
    git(repo, "update-ref", reference, head)
    git(project, "fetch", "--quiet", str(repo.resolve()), reference)
    git(repo, "update-ref", "-d", reference)
    git(project, "checkout", "--quiet", "--detach", head)
    return base, head


def write_programs(directory, claude):
    """The program `claude` in the place of the model's, and a linter that only
    fails: the real one loads plugins and settings that the project names."""
    directory.mkdir()
    (directory / "claude").write_text(claude, encoding="utf-8")
    (directory / "claude").chmod(0o755)
    (directory / "golangci-lint").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    (directory / "golangci-lint").chmod(0o755)


class Interrupted(Exception):
    """autoreview was killed, so there is no result."""


def review(args, project, commits, caches, options, timeout=1800):
    """The report (None if there is none) and the output of autoreview, which runs
    without the variables of this shell.

    It starts git, go and others outside of a sandbox, so nothing that the project
    installed may be on its PATH, or be taken for a Go toolchain that go.mod asks
    for. autoreview finds the project's `.venv` itself."""
    scratch = project.parent
    config_home = write_config({"network": False, "readablePaths": [f"{caches}/go/pkg/mod"]})
    env = {"HOME": os.environ["HOME"], "LANG": "C.UTF-8", "PATH": f"{scratch}/bin:{args.path}",
           "XDG_CONFIG_HOME": config_home, "XDG_CACHE_HOME": f"{scratch}/cache", "GOPATH": f"{caches}/go",
           "GOTOOLCHAIN": "local"}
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


def prove(args, record):
    repo = clone(args.workdir, record["repo"], args.depth, record["commit"])
    if "source" not in record:
        record = files_of(repo, record)
    result = {key: record[key] for key in ("repo", "language", "split", "commit")}
    found = find_test(repo, record)
    if not found:
        return {**result, "outcome": "no single test to run"}
    target, name = found
    result["test"] = f"{target}::{name}"
    with tempfile.TemporaryDirectory(dir=args.workdir) as scratch:
        scratch = Path(scratch).resolve()
        project = scratch / "project"
        base, head = make_project(repo, record, target, project)
        line = changed_line(project, base, head, record["source"])
        if not line:
            return {**result, "outcome": "no line to report"}
        caches = args.workdir.resolve() / "caches" / record["repo"].replace("/", "__")
        problem = INSTALL[record["language"]](Sandbox(project, caches), [target])
        if problem:
            return {**result, "outcome": "can't be installed", "detail": problem[-1500:]}
        # They can name programs to start and a place to push to.
        if os.path.lexists(project / ".autoreview"):
            return {**result, "outcome": "brings its own settings for autoreview"}
        path, number, text = line
        answers = {
            "finding": {"category": "correctness", "severity": "high", "confidence": 0.7, "title": "The bug", "message": "The bug.",
                        "location": {"path": path, "range": {"startLine": number, "endLine": number}, "snippet": text}},
            "test": {"skip": False, "reason": "the shipped test", "file": target, "mode": "create", "name": name,
                     "code": show(repo, record["commit"], target)},
        }
        write_programs(scratch / "bin", STAND_IN)
        (scratch / "bin" / "answers.json").write_text(json.dumps(answers), encoding="utf-8")
        report, output = review(args, project, (base, head), caches, ["--tier", "standard", "--execute", "repro"])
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
