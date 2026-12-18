#!/usr/bin/env python3
"""Review whole repositories at one commit and keep the bug-class findings.

This measures precision on mature code, independently of any fix: every
finding a rule reports in a maintained project either points at a real defect
or is a false positive. The review compares the upstream commit's tree with an
empty tree, so every file is in scope. Findings from rules that replay can
score (see replay.rs) and that are in the correctness, security or
performance categories are written to --out as JSON lines; design, style and
duplication advice is counted but not kept, since it has no defect to verify.
"""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import shutil
import subprocess

import yaml

EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
REPLAYABLE = {"ast-grep", "autoreview-frameworks", "autoreview-dataflow", "autoreview-rust",
              "autoreview-mybatis", "autoreview-npm-package"}
KEPT = {"correctness", "security", "performance"}
REPORT_LINE = re.compile(r"report written: (\S+)")


def git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, check=True, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repos", type=Path, required=True)
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--autoreview", default="autoreview")
    parser.add_argument("--split", help="only repositories whose split field has this value")
    parser.add_argument("--clone", action="store_true",
                        help="shallow-clone missing repositories into --workdir and delete them after review")
    parser.add_argument("--timeout", type=int, default=3600, help="seconds allowed per repository review")
    parser.add_argument("--skip", type=Path, action="append", default=[],
                        help="earlier --out files whose repositories are already reviewed")
    parser.add_argument("--shard", default="0/1",
                        help="i/n: review only every n-th repository starting at i, to run n processes")
    parser.add_argument("--max-files", type=int, default=0,
                        help="skip repositories that track more files than this (0: no limit)")
    args = parser.parse_args()
    done = set()
    for path in [args.out, *args.skip]:
        if path.exists():
            done |= {json.loads(line)["repo"] for line in path.read_text(encoding="utf-8").splitlines() if line}
    shard, shards = map(int, args.shard.split("/"))
    entries = yaml.safe_load(args.repos.read_text(encoding="utf-8"))["repositories"]
    for index, entry in enumerate(entries):
        if index % shards != shard:
            continue
        slug = entry["repo"]
        repo = args.workdir / slug.replace("/", "__")
        if slug in done or (args.split and entry.get("split") != args.split):
            continue
        cloned = False
        if not repo.exists() and args.clone:
            clone = subprocess.run(["git", "clone", "--quiet", "--depth", "1", f"https://github.com/{slug}.git",
                                    str(repo)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            if clone.returncode:
                print(f"{slug}: clone failed: {clone.stderr.strip()[-200:]}", flush=True)
                shutil.rmtree(repo, ignore_errors=True)
                continue
            cloned = True
        if not repo.exists():
            continue
        tracked = len(git(repo, "ls-files").splitlines())
        if args.max_files and tracked > args.max_files:
            print(f"{slug}: skipped, {tracked} tracked files", flush=True)
            if cloned:
                shutil.rmtree(repo, ignore_errors=True)
            continue
        try:
            review(args, entry, repo)
        finally:
            if cloned:
                shutil.rmtree(repo, ignore_errors=True)


def review(args, entry, repo):
    slug = entry["repo"]
    commit = git(repo, "rev-parse", "HEAD")
    empty = git(repo, "commit-tree", EMPTY_TREE, "-m", "empty")
    head = git(repo, "commit-tree", f"{commit}^{{tree}}", "-p", empty, "-m", "snapshot")
    try:
        result = subprocess.run([args.autoreview, "diff", "--base", empty, "--head", head, "--static-only",
                                 "--no-finding-details"], cwd=repo, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=args.timeout)
    except subprocess.TimeoutExpired:
        print(f"{slug}: review timed out after {args.timeout}s", flush=True)
        return
    match = REPORT_LINE.search(result.stdout)
    if not match:
        print(f"{slug}: review failed\n{result.stdout[-1000:]}", flush=True)
        return
    report = json.loads(Path(match[1]).read_text(encoding="utf-8"))
    totals = Counter(f["category"] for f in report["findings"])
    kept = [f for f in report["findings"]
            if f["source"].get("tool") in REPLAYABLE and f["category"] in KEPT]
    with args.out.open("a", encoding="utf-8") as out:
        out.write(json.dumps({
            "repo": slug, "license": entry["license"], "commit": commit, "totals": totals,
            "language": entry.get("language"), "split": entry.get("split"),
            "findings": [{
                "tool": f["source"]["tool"], "rule": f["source"].get("ruleId"), "category": f["category"],
                "path": f["location"]["path"], "line": f["location"]["range"]["startLine"],
                "message": f.get("message"),
            } for f in kept],
        }) + "\n")
    print(f"{slug}: {len(report['findings'])} findings, {len(kept)} kept", flush=True)


if __name__ == "__main__":
    main()
