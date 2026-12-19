#!/usr/bin/env python3
"""Mine historical fix commits for findings that the fix removed or introduced.

For every selected commit C with parent P, the miner runs two static reviews:

* forward:  P -> C with ``--new-findings``. These are findings the commit
  introduced on its changed lines, which is what a reviewer would have seen
  on the pull request.
* reverse:  C -> R with ``--new-findings``, where R is a synthetic commit whose
  tree is P. These are findings that existed on the lines the commit changed
  and that the commit removed.

A finding removed by a commit whose message describes a fix is a *candidate*
true positive. It still needs a human verdict before it becomes a replay
case: refactors and line moves can also make a finding disappear. See
``README.md`` for the labelling procedure.

Output is one JSON object per commit, appended to ``--out``.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import subprocess
import sys
import threading
import time

import yaml

FIX_MESSAGE = re.compile(
    r"\b(fix(e[sd])?|bug|leak|crash|race|panic|npe|null|nil|deadlock|unclosed|"
    r"not closed|close[sd]?|await(ed)?|ignored?|unused|swallow\w*|overflow|"
    r"off[- ]by[- ]one|wrong|incorrect|typo)\b",
    re.IGNORECASE,
)
NOT_FIX = re.compile(r"^(revert|merge|bump|release|docs?|chore|ci|build|test|style)\b|\bchangelog\b", re.I)
SOURCE_SUFFIXES = {
    ".go", ".java", ".kt", ".kts", ".scala", ".ts", ".tsx", ".js", ".jsx", ".mjs",
    ".cjs", ".rs", ".py", ".rb", ".php", ".cs", ".c", ".h", ".ex", ".exs", ".sol",
}
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|testdata|fixtures?)/|(_test\.go|Test\.java|"
                       r"Tests?\.kt|\.test\.[jt]sx?|\.spec\.[jt]sx?|_spec\.rb|test_[^/]*\.py)$")
REPORT_LINE = re.compile(r"report written: (\S+)")
LOCK = threading.Lock()


def git(repo, *args, check=True):
    return subprocess.run(["git", *args], cwd=repo, check=check, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600).stdout


def clone(workdir, slug):
    repo = workdir / slug.replace("/", "__")
    if not repo.exists():
        subprocess.run(["git", "clone", "--quiet", "--no-checkout",
                        f"https://github.com/{slug}.git", str(repo)], check=True, timeout=1800)
    return repo


def candidate_commits(repo, limit, max_files, max_lines):
    log = git(repo, "log", "--no-merges", "--first-parent", "-n", str(limit * 20),
              "--format=%x00%H%x01%s", "--numstat")
    selected = []
    for chunk in log.split("\0")[1:]:
        head, _, stats = chunk.partition("\n")
        sha, _, subject = head.partition("\x01")
        if not FIX_MESSAGE.search(subject) or NOT_FIX.search(subject):
            continue
        files, lines = [], 0
        for row in stats.strip().splitlines():
            added, deleted, path = row.split("\t", 2)
            if added == "-":
                continue
            lines += int(added) + int(deleted)
            if Path(path).suffix in SOURCE_SUFFIXES and not TEST_PATH.search(path):
                files.append(path)
        if not files or len(files) > max_files or lines > max_lines:
            continue
        selected.append({"commit": sha, "subject": subject, "files": files, "lines": lines})
        if len(selected) == limit:
            break
    return selected


def review(repo, binary, base, head):
    started = time.monotonic()
    result = subprocess.run(
        [binary, "diff", "--base", base, "--head", head, "--static-only", "--new-findings",
         "--no-finding-details"],
        cwd=repo, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1800,
    )
    match = REPORT_LINE.search(result.stdout)
    if not match:
        return {"error": result.stdout[-2000:], "seconds": round(time.monotonic() - started, 1)}
    report = json.loads(Path(match[1]).read_text(encoding="utf-8"))
    findings = [{
        "tool": f["source"].get("tool"), "rule": f["source"].get("ruleId"),
        "category": f.get("category"), "severity": f.get("severity"),
        "path": f["location"]["path"], "line": f["location"]["range"]["startLine"],
        "endLine": f["location"]["range"].get("endLine"), "message": f.get("message"),
        "snippet": f["location"].get("snippet"),
    } for f in report["findings"]]
    return {
        "findings": findings, "seconds": round(time.monotonic() - started, 1),
        "coverage": report.get("analysisCoverage", []),
        "gate": report["summary"]["gate"],
    }


def mine_commit(repo, binary, slug, license_id, item):
    commit = item["commit"]
    parent = git(repo, "rev-parse", f"{commit}^").strip()
    tree = git(repo, "rev-parse", f"{parent}^{{tree}}").strip()
    revert = subprocess.run(
        ["git", "-c", "user.name=miner", "-c", "user.email=miner@example.invalid",
         "commit-tree", tree, "-p", commit, "-m", "reverse"],
        cwd=repo, check=True, text=True, stdout=subprocess.PIPE, timeout=60,
    ).stdout.strip()
    record = {"repo": slug, "license": license_id, "parent": parent, **item}
    record["introduced"] = review(repo, binary, parent, commit)
    record["removed"] = review(repo, binary, commit, revert)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repos", type=Path, default=Path(__file__).with_name("repos.yaml"))
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--autoreview", default="autoreview")
    parser.add_argument("--per-repo", type=int, default=60)
    parser.add_argument("--max-files", type=int, default=4)
    parser.add_argument("--max-lines", type=int, default=150)
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--only", nargs="*", help="limit to these owner/name slugs")
    args = parser.parse_args()

    args.workdir.mkdir(parents=True, exist_ok=True)
    done = set()
    if args.out.exists():
        for line in args.out.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            done.add((row["repo"], row["commit"]))
    repos = yaml.safe_load(args.repos.read_text(encoding="utf-8"))["repositories"]
    for entry in repos:
        slug = entry["repo"]
        if args.only and slug not in args.only:
            continue
        try:
            repo = clone(args.workdir, slug)
        except subprocess.SubprocessError as error:
            print(f"{slug}: clone failed: {error}", file=sys.stderr)
            continue
        items = [item for item in candidate_commits(repo, entry.get("limit", args.per_repo),
                                                    args.max_files, args.max_lines)
                 if (slug, item["commit"]) not in done]
        print(f"{slug}: {len(items)} commits", file=sys.stderr, flush=True)

        def work(item, repo=repo, slug=slug, license_id=entry["license"]):
            try:
                record = mine_commit(repo, args.autoreview, slug, license_id, item)
            except Exception as error:  # keep mining; the record shows the failure
                record = {"repo": slug, **item, "error": repr(error)}
            with LOCK, args.out.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record) + "\n")

        with ThreadPoolExecutor(args.jobs) as pool:
            list(pool.map(work, items))


if __name__ == "__main__":
    main()
