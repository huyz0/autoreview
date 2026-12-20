#!/usr/bin/env python3
"""Measure false alarms of `--execute repro` on ordinary merged changes.

execution.py only reviews changes known to add a defect, so every finding it
tests is probably real and a reproduced test is never a false alarm there.
This script reviews ordinary first-parent commits (squash-merged pull
requests) instead, where most findings are expected to be wrong, records
every finding execution tested, and scores them against hand labels.

Commits are picked from each repository's default branch: the most recent
first-parent commits (squash merges or merge commits, diffed against their
first parent) in the --days before --before that change 1 to --max-files non-test
files in the language, with --min-lines to --max-lines changed lines, and
whose subject does not look like a fix, revert or dependency bump. Each is
reviewed as its parent tree followed by its own tree and message, in a fresh
repository with no other history.

Workflow:
  1. Run the reviews: results go to --out as JSON lines, one per commit.
  2. Label: `--template labels.yaml` writes a label stub for every tested
     finding not yet labelled. Set `real` to true (a defect a maintainer
     would fix), false (a false alarm) or leave it null (cannot tell), with
     a one-line `why`.
  3. Score: `--labels labels.yaml` prints, for real and false findings, how
     often execution reproduced them. A reproduced false finding is a false
     alarm that execution made look confirmed.
"""

import argparse
from collections import Counter
from datetime import date, timedelta
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

import yaml

sys.path.insert(0, str(Path(__file__).parent))
from assisted import REPORT_LINE, fresh_dir, git  # noqa: E402
from execution import DEFAULT_SETTINGS, append_record, execution_gaps, prefetch_go, write_config  # noqa: E402

SKIP_SUBJECT = re.compile(r"\b(fix|fixes|fixed|bug|revert|bump|deps?|dependabot|backport)\b", re.IGNORECASE)
LANGUAGES = {".go": ("_test.go",), ".py": ("test_", "_test.py"), ".rs": ("tests/",)}


def fetch_history(workdir, slug, before, days):
    """A clone of `slug`'s default branch from `days` before `before` on; returns (path, head)."""
    repo = workdir / "prs" / slug.replace("/", "__")
    if not repo.exists():
        repo.mkdir(parents=True)
        git(repo, "init", "--quiet")
    since = (date.fromisoformat(before) - timedelta(days=days)).isoformat()
    git(repo, "fetch", "--quiet", f"--shallow-since={since}", f"https://github.com/{slug}.git", "HEAD")
    return repo, git(repo, "rev-parse", "FETCH_HEAD")


def is_source(path, suffix):
    if not path.endswith(suffix) or "vendor/" in path or "testdata/" in path:
        return False
    return not any(marker in path for marker in LANGUAGES[suffix])


def changed_files(repo, commit, suffix):
    """{path: changed lines} for the commit's non-test source files against its
    first parent, or None for a binary change."""
    out = git(repo, "diff", "--numstat", "--no-renames", f"{commit}^1", commit)
    files = {}
    for line in out.splitlines():
        added, removed, path = line.split("\t", 2)
        if added == "-":
            return None
        if is_source(path, suffix):
            files[path] = int(added) + int(removed)
    return files


def candidates(repo, head, args):
    """First-parent commits that look like ordinary feature or refactor changes, newest first."""
    log = git(repo, "log", "--first-parent", f"--before={args.before}", "--format=%H%x09%s", head)
    # The oldest commit's parent is cut off by the shallow fetch.
    for line in log.splitlines()[:-1]:
        commit, subject = line.split("\t", 1)
        if SKIP_SUBJECT.search(subject):
            continue
        files = changed_files(repo, commit, args.language)
        if not files or len(files) > args.max_files:
            continue
        if args.min_lines <= sum(files.values()) <= args.max_lines:
            yield commit, subject, sorted(files)


def isolated_pair(workdir, repo, commit):
    """A fresh repository with the commit's parent tree and then the commit
    itself (tree and message), so the review sees no later history.
    Returns (repository path, base, head)."""
    ident = ["-c", "user.name=corpus", "-c", "user.email=corpus@example.invalid"]
    message = git(repo, "log", "-1", "--format=%B", commit)
    base = git(repo, *ident, "commit-tree", f"{commit}^1^{{tree}}", "-m", "Snapshot")
    head = git(repo, *ident, "commit-tree", f"{commit}^{{tree}}", "-p", base, "-m", message)
    isolated, source = fresh_dir(workdir, repo, commit)
    git(isolated, "init", "--quiet")
    git(repo, "update-ref", "refs/corpus/isolated", head)
    git(isolated, "fetch", "--quiet", source, "refs/corpus/isolated")
    git(repo, "update-ref", "-d", "refs/corpus/isolated")
    git(isolated, "checkout", "--quiet", "--detach", head)
    return isolated, base, head


def tested_findings(report):
    rows = []
    for finding in report["findings"]:
        reproduction = (finding.get("meta") or {}).get("reproduction")
        if not reproduction:
            continue
        rows.append({
            "path": finding["location"]["path"],
            "line": finding["location"]["range"]["startLine"],
            "title": finding.get("title"),
            "message": finding.get("message"),
            "status": reproduction["status"],
            "reason": reproduction.get("reason", ""),
            "retries": reproduction.get("retries", []),
            "test": (reproduction.get("test") or {}).get("code"),
            "failure": (reproduction.get("head") or {}).get("excerpt"),
        })
    return rows


def run_autoreview(args, repo, base, head, config_home):
    command = [args.autoreview, "diff", "--base", base, "--head", head, "--no-finding-details",
               "--execute", "repro"]
    if args.backend:
        command += ["--backend", args.backend]
    if args.untrusted:
        command.append("--execute-untrusted")
    return subprocess.run(command, cwd=repo, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          timeout=7200, env={**os.environ, "XDG_CONFIG_HOME": config_home}).stdout


def review(args, slug, commit, subject, files, repo, config_home):
    isolated, base, head = isolated_pair(args.workdir, repo, commit)
    prefetch_error = prefetch_go(isolated, head, files[0]) if args.prefetch and args.language == ".go" else None
    started = time.monotonic()
    output = run_autoreview(args, isolated, base, head, config_home)
    record = {"repo": slug, "commit": commit, "subject": subject, "files": files,
              "seconds": round(time.monotonic() - started, 1)}
    if prefetch_error:
        record["prefetchError"] = prefetch_error
    match = REPORT_LINE.search(output)
    if not match:
        record["error"] = output[-1500:]
        return record
    report = json.loads(Path(match[1]).read_text(encoding="utf-8"))
    record.update({
        "tested": tested_findings(report),
        "findings": len(report["findings"]),
        "costs": report["costs"]["total"],
        "execution": report["costs"].get("perStage", {}).get("execution"),
        "gaps": execution_gaps(report),
    })
    return record


def finding_key(record, finding):
    return f"{record['repo']}@{record['commit'][:12]} {finding['path']}:{finding['line']} {finding['title']}"


def read_rows(out):
    return [json.loads(line) for line in out.read_text().splitlines()] if out.exists() else []


def write_template(rows, path):
    """Adds a label stub for every tested finding not in `path` yet."""
    labels = yaml.safe_load(path.read_text()) if path.exists() else None
    labels = labels or {}
    for record in rows:
        for finding in record.get("tested", []):
            labels.setdefault(finding_key(record, finding), {"real": None, "why": ""})
    path.write_text(yaml.safe_dump(labels, sort_keys=True, allow_unicode=True, width=120))
    print(f"{len(labels)} findings in {path}")


def summarize(rows, labels):
    reviewed = [r for r in rows if "error" not in r]
    findings = [(r, f) for r in reviewed for f in r["tested"]]
    print(f"\n{len(reviewed)} commits reviewed, {len(rows) - len(reviewed)} failed; "
          f"{sum(r['findings'] for r in reviewed)} findings, {len(findings)} tested")
    groups = {True: "real", False: "false alarm", None: "unlabelled or unsure"}
    for value, name in groups.items():
        group = [f for r, f in findings if (labels.get(finding_key(r, f)) or {}).get("real") is value]
        counts = Counter(f["status"] for f in group)
        print(f"{name}: {len(group)} tested, {counts['reproduced']} reproduced, "
              f"{counts['not_reproduced']} not reproduced, {counts['inconclusive']} inconclusive")
    retries = Counter(reason for _, f in findings for reason in f["retries"])
    if retries:
        print("retries: " + ", ".join(f"{reason} {count}" for reason, count in retries.most_common()))
    stages = [r["execution"] for r in reviewed if r.get("execution")]
    usd = sum(r["costs"].get("usd") or 0 for r in reviewed)
    minutes = sum(stage.get("wallMs", 0) for stage in stages) / 60000
    print(f"total ${usd:.2f}; execution stage {minutes:.1f} min over {len(stages)} reviews")


def pick(args, done):
    """(slug, commit, subject, files, clone) for every commit still to review."""
    for slug in args.repos:
        repo, head = fetch_history(args.workdir, slug, args.before, args.days)
        chosen = 0
        for commit, subject, files in candidates(repo, head, args):
            if chosen == args.per_repo:
                break
            chosen += 1
            if (slug, commit) not in done:
                yield slug, commit, subject, files, repo


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--repos", nargs="+", default=[], help="owner/name of each repository to sample")
    parser.add_argument("--per-repo", type=int, default=3)
    parser.add_argument("--language", default=".go", choices=sorted(LANGUAGES))
    parser.add_argument("--before", default="2026-06-01", help="only commits older than this, so later fixes are visible")
    parser.add_argument("--days", type=int, default=120, help="how far before --before to look for commits")
    parser.add_argument("--max-files", type=int, default=6)
    parser.add_argument("--min-lines", type=int, default=30)
    parser.add_argument("--max-lines", type=int, default=400)
    parser.add_argument("--autoreview", default="autoreview")
    parser.add_argument("--backend", help="override agents.backend, e.g. claude-code")
    parser.add_argument("--settings", type=Path, help="YAML for the execution section (default: network off)")
    parser.add_argument("--prefetch", action="store_true", help="download Go module dependencies first")
    parser.add_argument("--untrusted", action="store_true", help="pass --execute-untrusted (no sandbox here)")
    parser.add_argument("--template", type=Path, help="write label stubs for tested findings to this file and exit")
    parser.add_argument("--labels", type=Path, help="score against these labels")
    args = parser.parse_args()
    if os.sep in args.autoreview:
        args.autoreview = str(Path(args.autoreview).resolve())
    if args.template:
        write_template(read_rows(args.out), args.template)
        return
    settings = yaml.safe_load(args.settings.read_text()) if args.settings else DEFAULT_SETTINGS
    done = {(r["repo"], r["commit"]) for r in read_rows(args.out)}
    config_home = write_config(settings)
    for slug, commit, subject, files, repo in pick(args, done):
        record = review(args, slug, commit, subject, files, repo, config_home)
        append_record(args.out, record)
        statuses = Counter(f["status"] for f in record.get("tested", []))
        print(f"{slug} {commit[:12]} {subject[:60]}: {dict(statuses) if 'tested' in record else 'error'}",
              flush=True)
    shutil.rmtree(config_home, ignore_errors=True)
    labels = yaml.safe_load(args.labels.read_text()) if args.labels else None
    summarize(read_rows(args.out), labels or {})


if __name__ == "__main__":
    main()
