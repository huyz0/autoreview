#!/usr/bin/env python3
"""Compare how two builds of autoreview report wasted CPU and memory.

Each case is a fix from cases.yaml (`repo`, `commit`), reversed as in
assisted.py, so that the review sees the change that brings the waste in. Only
its source files are reversed, and its tests are in neither version: a deleted
test would name the bug. With
--ordinary, the commits are reviewed as they were made, to count false alarms.
Each build (--build name=path) reviews every case --repeat times. The tier and
the number of reviewers are fixed, so that both builds make the same calls:
one for correctness, and no second look at findings.

    resource_review.py --cases cases.yaml --workdir w --out out.jsonl \\
        --build old=/path/a --build new=/path/b --max-usd 10

Failed reviews are tried again when the script is started again. A case that
ends with fewer reviews by one build than by the other has to be left out of a
comparison.

This prints no score. Whether a finding names the labelled waste is read by a
person or model from the findings in --out.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import random
import subprocess
import sys
import threading
import time

import yaml

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parent.parent / "mining")]
from assisted import REPORT_LINE, append_record, blind_pair, clone, fresh_dir, git  # noqa: E402
from fixes import SOURCE, TEST  # noqa: E402

# As autoreview's own defaults, but for the number of reviewers.
BUDGETS = {
    "quick": {"maxTurns": 4, "model": "cheap", "totalTokenCap": 80_000, "wallClockSec": 120},
    "standard": {"maxTurns": 10, "model": "standard", "totalTokenCap": 400_000, "wallClockSec": 480},
    "deep": {"maxTurns": 25, "model": "standard", "totalTokenCap": 1_500_000, "wallClockSec": 1800},
}


NO_ANSWER = {"specialist_failed", "backend_unavailable", "budget_exhausted"}


def configure(repo):
    """autoreview reads the settings from the working tree; they aren't part of the change."""
    tiers = {}
    for tier, budget in BUDGETS.items():
        agent = {key: budget[key] for key in ("maxTurns", "model")}
        tiers[tier] = {"maxAgents": 1, "perAgent": agent, **{key: budget[key] for key in ("totalTokenCap", "wallClockSec")}}
    config = {"verify": {"enabled": False}, "budgets": {"tiers": tiers}}
    (repo / ".autoreview").mkdir(exist_ok=True)
    (repo / ".autoreview" / "config.yaml").write_text(yaml.safe_dump(config), encoding="utf-8")
    # It would take the only place in a change to dependencies or sensitive paths.
    security = repo / ".autoreview" / "skills" / "security"
    security.mkdir(parents=True, exist_ok=True)
    manifest = {"id": "security", "title": "Off", "version": "0.1.0", "categories": ["security"], "languages": ["*"], "triggers": {},
                "costClass": "quick", "tools": {}, "outputContract": "findings-json-v1"}
    (security / "skill.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    (security / "instructions.md").write_text("Off", encoding="utf-8")


def reversed_source(workdir, repo, commit):
    """As `blind_pair`, but the fix's tests, changelog and so on are left out of both versions."""
    blind, base, head = blind_pair(workdir, repo, commit)
    for path in git(blind, "diff", "--name-only", "--no-renames", "-z", base, head).split("\0"):
        if not SOURCE.search(path) or TEST.search(path):
            continue
        if git(blind, "ls-tree", base, "--", path):
            git(blind, "checkout", base, "--", path)
        else:
            git(blind, "rm", "--quiet", "--", path)
    ident = ["-c", "user.name=corpus", "-c", "user.email=corpus@example.invalid"]
    new_base = git(blind, *ident, "commit-tree", git(blind, "write-tree"), "-m", "Snapshot")
    new_head = git(blind, *ident, "commit-tree", f"{head}^{{tree}}", "-p", new_base, "-m", "Update")
    git(blind, "checkout", "--quiet", "--force", "--detach", new_head)
    # No name may lead to the whole fix.
    (blind / ".git" / "FETCH_HEAD").unlink(missing_ok=True)
    git(blind, "reflog", "expire", "--expire=now", "--all")
    return blind, new_base, new_head


def in_order(workdir, repo, commit):
    """As `blind_pair`, for the change as it was made."""
    ident = ["-c", "user.name=corpus", "-c", "user.email=corpus@example.invalid"]
    base = git(repo, *ident, "commit-tree", f"{commit}^^{{tree}}", "-m", "Snapshot")
    head = git(repo, *ident, "commit-tree", f"{commit}^{{tree}}", "-p", base, "-m", "Update")
    blind, source = fresh_dir(workdir, repo, commit)
    git(blind, "init", "--quiet")
    git(repo, "update-ref", "refs/corpus/blind", head)
    git(blind, "fetch", "--quiet", source, "refs/corpus/blind")
    git(repo, "update-ref", "-d", "refs/corpus/blind")
    git(blind, "checkout", "--quiet", "--detach", head)
    return blind, base, head


def output_of(command, repo, timeout):
    result = subprocess.run(command, cwd=repo, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    return result.stdout


def review(args, pair, build):
    repo, base, head = pair
    command = [args.build[build], "diff", "--base", base, "--head", head, "--tier", args.tier, "--no-finding-details"]
    started = time.monotonic()
    record = {"build": build}
    try:
        output = output_of(command, repo, BUDGETS[args.tier]["wallClockSec"] + 900)
    except subprocess.TimeoutExpired:
        return {**record, "error": "autoreview took too long"}
    record["seconds"] = round(time.monotonic() - started, 1)
    match = REPORT_LINE.search(output)
    if not match:
        return {**record, "error": output[-1500:]}
    report = json.loads(Path(match[1]).read_text(encoding="utf-8"))
    total = report["costs"]["total"]
    findings = [{key: finding.get(key) for key in ("category", "severity", "confidence", "title", "message")}
                | {"path": finding["location"]["path"], "line": finding["location"]["range"]["startLine"]}
                for finding in report["findings"] if finding["source"]["kind"] == "agent"]
    # Without an answer of the model the report is empty, which isn't "nothing found".
    failed = [gap for gap in report.get("analysisCoverage", []) if gap.get("reason") in NO_ANSWER]
    if failed or not total.get("inputTokens"):
        record["error"] = str(failed or "the model wasn't asked")
    return {**record, "findings": findings, "costs": total, "specialists": [s["aspect"] for s in report["plan"]["specialists"]]}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--build", action="append", required=True, help="name=path of an autoreview binary")
    parser.add_argument("--ordinary", action="store_true")
    parser.add_argument("--tier", default="standard", choices=("quick", "standard", "deep"))
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--max-usd", type=float, required=True, help="start no review once the reported usage passes this")
    args = parser.parse_args()
    args.build = {name: str(Path(path).resolve()) for name, path in (item.split("=", 1) for item in args.build)}
    args.workdir.mkdir(parents=True, exist_ok=True)
    cases = yaml.safe_load(args.cases.read_text(encoding="utf-8"))["cases"]
    random.Random(1).shuffle(cases)
    rows = [json.loads(line) for line in args.out.read_text().splitlines()] if args.out.exists() else []
    done = {(r["repo"], r["commit"], r["build"], r["round"], r["tier"], r["ordinary"]) for r in rows if "error" not in r}
    spent = [sum(r.get("costs", {}).get("usd") or 0 for r in rows)]
    lock = threading.Lock()

    def one(case):
        if spent[0] >= args.max_usd:
            return
        try:
            pair = (in_order if args.ordinary else reversed_source)(args.workdir, clone(args.workdir, case["repo"], case["commit"]), case["commit"])
        except subprocess.CalledProcessError as error:
            print(f"{case['repo']} {case['commit'][:10]}: {error.stderr[-200:]}", flush=True)
            return
        configure(pair[0])
        for number in range(args.repeat):
            # Only here, so that no build is left without the others' review.
            if spent[0] >= args.max_usd:
                return
            for build in args.build:
                key = (case["repo"], case["commit"], build, number, args.tier, args.ordinary)
                if key in done:
                    continue
                record = {"repo": case["repo"], "commit": case["commit"], "round": number, "tier": args.tier, "ordinary": args.ordinary, "bug": case.get("bug"), **review(args, pair, build)}
                with lock:
                    spent[0] += record.get("costs", {}).get("usd") or 0
                    append_record(args.out, record)
                    print(f"{case['repo']} {build}: {len(record.get('findings', []))} findings, ${spent[0]:.2f} so far"
                          + (", failed" if "error" in record else ""), flush=True)

    # Two cases of one repository would write to the same clone at the same time.
    by_repo = {}
    for case in cases[: args.limit]:
        by_repo.setdefault(case["repo"], []).append(case)
    with ThreadPoolExecutor(args.jobs) as pool:
        list(pool.map(lambda group: [one(case) for case in group], by_repo.values()))


if __name__ == "__main__":
    main()
