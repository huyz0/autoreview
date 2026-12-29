#!/usr/bin/env python3
"""Collect small bug-fix commits from each repository's recent history.

This is the input for finding *new* rules: a fix commit shows a defect the
static checks could have reported before it was fixed. Unlike mine.py, this
runs no review. It only records each fix's diff, so it is cheap enough for
hundreds of repositories:

    fixes.py --repos repos-1k.yaml --repos repos-500.yaml --workdir /tmp/fx \\
        --out fixes.jsonl --depth 400

A commit is kept when its message reads like a fix (see FIX_MESSAGE in
mine.py), it touches at most --max-files non-test source files, and it
changes at most --max-lines lines in them. Each output line holds the
repository, its language and split, the commit, its parent, the message and
the unified diff of the kept files (test files are left out of the diff).

With --about resources, only fixes of wasted CPU or memory are kept, by their
subject. With --about ordinary, one random change per repository, for counting
false alarms, except those that call themselves documentation, tests and so on.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import random
from pathlib import Path
import re
import shutil
import subprocess
import threading

import yaml

from mine import FIX_MESSAGE, NOT_FIX

RESOURCES = re.compile(
    r"\bO\([nN]\W?[\w²]|\b(quadratic|(memory|goroutine|thread|connection|handle|fd|listener|resource) leaks?|leak(s|ed|ing)?|unbounded"
    r"|busy[- ](loop|wait\w*)|spin(s|ning)?|infinite(ly)? (loop|recursion)|loops? forever|100% cpu|high cpu|cpu usage|memory usage"
    r"|oom|out of memory|n\+1|exponential|too much memory|excessive (memory|cpu|allocation)\w*|very slow|slow(ness)?)\b", re.I)
SOURCE = re.compile(r"\.(go|java|kt|kts|py|rs|ts|tsx|js|jsx|mjs|cjs|rb|php|cs)$")
TEST = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs|testdata|fixtures?|e2e|benchmarks?|examples?|docs?)(/|$)"
    r"|(_test\.go|Tests?\.(java|kt|cs)|\.(test|spec)\.[cm]?[jt]sx?|_spec\.rb|(^|/)test_[^/]*\.py|_test\.py)$",
    re.I,
)
VENDORED = re.compile(r"(^|/)(\.yarn|dist|vendor|third_party|node_modules)/|\.(min|bundle|pack)\.js$")


def git(repo_dir, *args, timeout=600):
    return subprocess.run(["git", "-C", str(repo_dir), *args], capture_output=True, text=True,
                          errors="replace", timeout=timeout)


def candidates(repo_dir, args):
    log = git(repo_dir, "log", "--no-merges", "--format=%x1e%H %P%x1f%s%x1f%b", "--numstat").stdout
    for block in log.split("\x1e")[1:]:
        head, _, numstat = block.partition("\n")
        parts = head.split("\x1f")
        shas, subject, body = parts[0].split(), parts[1], parts[2] if len(parts) > 2 else ""
        if len(shas) != 2 or NOT_FIX.search(subject):
            continue
        wanted = {"fixes": FIX_MESSAGE.search(subject + " " + body[:200]), "resources": RESOURCES.search(subject), "ordinary": True}
        if not wanted[args.about]:
            continue
        files, changed = [], 0
        for line in numstat.splitlines():
            cols = line.split("\t")
            if len(cols) != 3 or cols[0] == "-":
                continue
            path = cols[2]
            if SOURCE.search(path) and not TEST.search(path) and not VENDORED.search(path):
                files.append(path)
                changed += int(cols[0]) + int(cols[1])
        if 0 < len(files) <= args.max_files and args.min_lines <= changed <= args.max_lines:
            yield shas[0], shas[1], subject, files


def commits(repo_dir, args):
    found = list(candidates(repo_dir, args))
    if args.about == "ordinary":
        found = random.Random(repo_dir.name).sample(found, min(1, len(found)))
    return found


def mine(entry, args, lock):
    repo = entry["repo"]
    dest = args.workdir / repo.replace("/", "__")
    shutil.rmtree(dest, ignore_errors=True)
    try:
        clone = subprocess.run(["git", "clone", "--quiet", "--no-checkout", "--single-branch",
                                f"--depth={args.depth}", "--filter=blob:limit=512k",
                                f"https://github.com/{repo}.git", str(dest)],
                               capture_output=True, text=True, timeout=900)
        if clone.returncode:
            print(f"{repo}: clone failed", flush=True)
            return
        kept = 0
        for sha, parent, subject, files in commits(dest, args):
            diff = git(dest, "diff", "--unified=4", parent, sha, "--", *files).stdout
            if not diff:
                continue
            record = {"repo": repo, "language": entry.get("language"), "split": entry.get("split"),
                      "commit": sha, "parent": parent, "subject": subject, "files": files, "diff": diff}
            with lock:
                with args.out.open("a", encoding="utf-8") as out:
                    out.write(json.dumps(record) + "\n")
            kept += 1
        print(f"{repo}: {kept} fixes", flush=True)
    except subprocess.TimeoutExpired:
        print(f"{repo}: timed out", flush=True)
    finally:
        shutil.rmtree(dest, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repos", type=Path, action="append", required=True)
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--depth", type=int, default=400, help="commits of history to read per repository")
    parser.add_argument("--max-files", type=int, default=3)
    parser.add_argument("--max-lines", type=int, default=40)
    parser.add_argument("--min-lines", type=int, default=0)
    parser.add_argument("--about", choices=("fixes", "resources", "ordinary"), default="fixes")
    parser.add_argument("--max-repos", type=int)
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()

    done = set()
    if args.out.exists():
        done = {json.loads(line)["repo"] for line in args.out.open(encoding="utf-8")}
    entries = []
    for path in args.repos:
        entries += yaml.safe_load(path.read_text())["repositories"]
    # Interleave languages so partial output is already balanced.
    random.Random(0).shuffle(entries)
    entries = [e for e in entries[: args.max_repos] if e["repo"] not in done]
    args.workdir.mkdir(parents=True, exist_ok=True)
    lock = threading.Lock()
    with ThreadPoolExecutor(args.jobs) as pool:
        list(pool.map(lambda e: mine(e, args, lock), entries))


if __name__ == "__main__":
    main()
