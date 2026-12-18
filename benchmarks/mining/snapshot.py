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
    args = parser.parse_args()
    done = set()
    if args.out.exists():
        done = {json.loads(line)["repo"] for line in args.out.read_text(encoding="utf-8").splitlines()}
    for entry in yaml.safe_load(args.repos.read_text(encoding="utf-8"))["repositories"]:
        slug = entry["repo"]
        repo = args.workdir / slug.replace("/", "__")
        if slug in done or not repo.exists():
            continue
        commit = git(repo, "rev-parse", "HEAD")
        empty = git(repo, "commit-tree", EMPTY_TREE, "-m", "empty")
        head = git(repo, "commit-tree", f"{commit}^{{tree}}", "-p", empty, "-m", "snapshot")
        result = subprocess.run([args.autoreview, "diff", "--base", empty, "--head", head, "--static-only",
                                 "--no-finding-details"], cwd=repo, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=3600)
        match = REPORT_LINE.search(result.stdout)
        if not match:
            print(f"{slug}: review failed\n{result.stdout[-1000:]}", flush=True)
            continue
        report = json.loads(Path(match[1]).read_text(encoding="utf-8"))
        totals = Counter(f["category"] for f in report["findings"])
        kept = [f for f in report["findings"]
                if f["source"].get("tool") in REPLAYABLE and f["category"] in KEPT]
        with args.out.open("a", encoding="utf-8") as out:
            out.write(json.dumps({
                "repo": slug, "license": entry["license"], "commit": commit, "totals": totals,
                "findings": [{
                    "tool": f["source"]["tool"], "rule": f["source"].get("ruleId"), "category": f["category"],
                    "path": f["location"]["path"], "line": f["location"]["range"]["startLine"],
                    "message": f.get("message"),
                } for f in kept],
            }) + "\n")
        print(f"{slug}: {len(report['findings'])} findings, {len(kept)} kept", flush=True)


if __name__ == "__main__":
    main()
