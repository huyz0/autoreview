#!/usr/bin/env python3
"""Measure assisted (model) review on the corpus fix pairs.

For each `kind: fix` entry in labels.yaml, the script builds a change that
reintroduces the defect (see `blind_pair`: the fixed tree, then the defect's
tree on top, in a fresh repository with neutral commit messages, so the
reviewer cannot read the answer from the history) and reviews that change with `autoreview diff`, models enabled. A labelled
defect line counts as detected when a finding from a model stage, or from a
static rule, starts within --slack lines of it in the same file. Everything
else the review reports is counted but not labelled, so the output gives
detection rate, finding volume and cost, not precision.

Run it where the configured backend has credentials. Results go to --out as
JSON lines, one per case, and a summary is printed.
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

import yaml

HERE = Path(__file__).parent
REPORT_LINE = re.compile(r"report written: (\S+)")


def git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, check=True, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.strip()


def full_commits():
    """Map (repository, abbreviated commit) labels to full SHAs from the manifests.

    labels.yaml abbreviates commits, and GitHub only serves fetches of full
    SHAs, so the generated manifests (which build.py resolved) supply them.
    """
    commits = {}
    for manifest in sorted((HERE / "manifests").glob("*.yaml")):
        for case in yaml.safe_load(manifest.read_text(encoding="utf-8"))["cases"]:
            slug = case["name"].split(" ", 1)[0]
            for side in ("before", "after"):
                commits.setdefault(slug, set()).add(case[side]["commit"])
    return commits


def resolve(commits, slug, commit):
    matches = {full for full in commits.get(slug, ()) if full.startswith(commit)}
    if len(matches) != 1:
        sys.exit(f"{slug} {commit}: expected one manifest commit, found {len(matches)}; run build.py")
    return matches.pop()


def clone(workdir, slug, commit):
    repo = workdir / slug.replace("/", "__")
    if not repo.exists():
        repo.mkdir(parents=True)
        git(repo, "init", "--quiet")
    try:
        git(repo, "cat-file", "-e", f"{commit}^{{commit}}")
        git(repo, "cat-file", "-e", f"{commit}^^{{commit}}")
    except subprocess.CalledProcessError:
        git(repo, "fetch", "--quiet", "--depth=2", f"https://github.com/{slug}.git", commit)
    return repo


def fresh_dir(workdir, repo, fixed):
    """An empty directory for `blind_pair`, and the clone's absolute path."""
    blind = workdir / "blind" / f"{repo.name}-{fixed[:12]}"
    shutil.rmtree(blind, ignore_errors=True)
    blind.mkdir(parents=True)
    return blind, str(repo.resolve())


def blind_pair(workdir, repo, commit):
    """A fresh repository holding only two commits, base (the fixed tree, no
    parent) and head (the tree before the fix), both with neutral messages.

    Reviewing in the clone itself would let the model read the real fix and
    its message from `git log`, which inflates detection.
    Returns (repository path, base, head)."""
    fixed = git(repo, "rev-parse", f"{commit}^{{commit}}")
    ident = ["-c", "user.name=corpus", "-c", "user.email=corpus@example.invalid"]
    base = git(repo, *ident, "commit-tree", f"{fixed}^{{tree}}", "-m", "Snapshot")
    head = git(repo, *ident, "commit-tree", f"{fixed}^^{{tree}}", "-p", base, "-m", "Update")
    blind, source = fresh_dir(workdir, repo, fixed)
    git(blind, "init", "--quiet")
    git(repo, "update-ref", "refs/corpus/blind", head)
    git(blind, "fetch", "--quiet", source, "refs/corpus/blind")
    git(repo, "update-ref", "-d", "refs/corpus/blind")
    git(blind, "checkout", "--quiet", "--detach", head)
    return blind, base, head


def score(record, entry, report_path, slack):
    """Adds detection counts from a saved report to `record`."""
    report = json.loads(report_path.read_text(encoding="utf-8"))
    findings = [{"kind": f["source"].get("kind"), "tool": f["source"].get("tool"),
                 "rule": f["source"].get("ruleId"), "path": f["location"]["path"],
                 "line": f["location"]["range"]["startLine"], "title": f.get("title")}
                for f in report["findings"]]
    def hit(line, static):
        return any(f["path"] == entry["path"] and abs(f["line"] - line) <= slack
                   and (f["kind"] == "analyzer") == static for f in findings)
    record.update({
        "modelDetected": [line for line in entry["before"] if hit(line, False)],
        "staticDetected": [line for line in entry["before"] if hit(line, True)],
        "modelFindings": sum(f["kind"] != "analyzer" for f in findings),
        "staticFindings": sum(f["kind"] == "analyzer" for f in findings),
        "costs": report["costs"]["total"],
        # Zero tokens means the model stage did not run (for example, no credentials).
        "modelRan": report["costs"]["total"].get("inputTokens", 0) > 0, "tier": report.get("plan", {}).get("tier"),
        "findings": findings,
    })


def review_case(args, commits, entry):
    """Reviews one fix pair and returns its result record."""
    commit = resolve(commits, entry["repo"], entry["commit"])
    repo = clone(args.workdir, entry["repo"], commit)
    repo, base, reverse = blind_pair(args.workdir, repo, commit)
    command = [args.autoreview, "diff", "--base", base, "--head", reverse, "--no-finding-details"]
    if args.backend:
        command += ["--backend", args.backend]
    started = time.monotonic()
    result = subprocess.run(command, cwd=repo, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=3600)
    record = {"repo": entry["repo"], "commit": entry["commit"], "path": entry["path"], "rule": entry["rule"]["id"],
              "labelled": entry["before"], "seconds": round(time.monotonic() - started, 1)}
    match = REPORT_LINE.search(result.stdout)
    if not match:
        record["error"] = result.stdout[-1500:]
    else:
        score(record, entry, Path(match[1]), args.slack)
    return record


def append_record(out, record):
    with out.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--autoreview", default="autoreview")
    parser.add_argument("--backend", help="override agents.backend, e.g. claude-code")
    parser.add_argument("--slack", type=int, default=3)
    parser.add_argument("--limit", type=int)
    args = parser.parse_args()
    # The binary runs inside each clone, so a relative path must be anchored here.
    if os.sep in args.autoreview:
        args.autoreview = str(Path(args.autoreview).resolve())
    commits = full_commits()
    labels = [entry for entry in yaml.safe_load((HERE / "labels.yaml").read_text(encoding="utf-8"))["labels"]
              if entry["kind"] == "fix"][: args.limit]
    done = set()
    if args.out.exists():
        done = {(r["repo"], r["commit"], r["path"]) for r in map(json.loads, args.out.read_text().splitlines())}
    for entry in labels:
        key = (entry["repo"], entry["commit"], entry["path"])
        if key in done:
            continue
        record = review_case(args, commits, entry)
        append_record(args.out, record)
        print(f"{entry['repo']} {entry['commit']} {entry['path']}: "
              f"{record.get('modelDetected', 'error')} of {entry['before']}", flush=True)

    rows = [json.loads(line) for line in args.out.read_text().splitlines()]
    scored = [r for r in rows if "error" not in r]
    lines = sum(len(r["labelled"]) for r in scored)
    model = sum(len(r["modelDetected"]) for r in scored)
    static = sum(len(r["staticDetected"]) for r in scored)
    either = sum(len(set(r["modelDetected"]) | set(r["staticDetected"])) for r in scored)
    print(f"\n{len(scored)} cases reviewed, {len(rows) - len(scored)} failed")
    silent = sum(not r["modelRan"] for r in scored)
    if silent:
        print(f"warning: the model stage used no tokens in {silent} reviews; check backend credentials")
    print(f"labelled defect lines: {lines}; model detected {model}, static {static}, either {either}")
    print(f"model findings per review: {sum(r['modelFindings'] for r in scored) / max(len(scored), 1):.1f}")


if __name__ == "__main__":
    main()
