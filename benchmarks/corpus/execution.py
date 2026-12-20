#!/usr/bin/env python3
"""Measure `--execute repro` on the corpus fix pairs.

Uses the same reverse fix pairs as assisted.py: for each `kind: fix` entry in
labels.yaml the reviewed change reintroduces a defect a developer later
fixed, so the defect's lines are known. The review runs with models enabled
and `--execute repro`, and every finding that execution tested is recorded
with its result and whether it matches a labelled defect line (within
--slack lines, same file).

The question this answers is whether reproduction separates real findings
from the rest: if matched findings reproduce much more often than unmatched
ones, a reproduced test is a confidence signal worth acting on.

Run it where the configured backend has credentials and the projects'
toolchains (Go, a JDK, Node) are installed. Results go to --out as JSON
lines, one per case, and a summary is printed. Execution settings come from
--settings (YAML, the `execution` section of autoreview's config); the
default allows the network so builds can fetch dependencies.
"""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import yaml

sys.path.insert(0, str(Path(__file__).parent))
from assisted import HERE, REPORT_LINE, clone, full_commits, git, resolve  # noqa: E402

DEFAULT_SETTINGS = {"network": True, "runTimeoutSec": 600, "maxTargets": 5}


def tested(report, entry, slack):
    """Findings that execution tested, with whether each matches a labelled line."""
    rows = []
    for finding in report["findings"]:
        reproduction = (finding.get("meta") or {}).get("reproduction")
        if not reproduction:
            continue
        line = finding["location"]["range"]["startLine"]
        rows.append({
            "path": finding["location"]["path"],
            "line": line,
            "title": finding.get("title"),
            "matched": finding["location"]["path"] == entry["path"]
            and any(abs(line - labelled) <= slack for labelled in entry["before"]),
            "status": reproduction["status"],
            "reason": reproduction.get("reason", ""),
            "attempts": reproduction.get("attempts"),
            "base": (reproduction.get("base") or {}).get("outcome"),
        })
    return rows


def run_case(args, commits, entry, config_home):
    commit = resolve(commits, entry["repo"], entry["commit"])
    repo = clone(args.workdir, entry["repo"], commit)
    fixed = git(repo, "rev-parse", f"{commit}^{{commit}}")
    tree = git(repo, "rev-parse", f"{fixed}^^{{tree}}")
    reverse = git(repo, "-c", "user.name=corpus", "-c", "user.email=corpus@example.invalid",
                  "commit-tree", tree, "-p", fixed, "-m", "reintroduce the defect")
    command = [args.autoreview, "diff", "--base", fixed, "--head", reverse, "--no-finding-details",
               "--execute", "repro"]
    if args.backend:
        command += ["--backend", args.backend]
    if args.untrusted:
        command.append("--execute-untrusted")
    started = time.monotonic()
    result = subprocess.run(command, cwd=repo, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=7200, env={**os.environ, "XDG_CONFIG_HOME": config_home})
    record = {"repo": entry["repo"], "commit": entry["commit"], "path": entry["path"],
              "labelled": entry["before"], "seconds": round(time.monotonic() - started, 1)}
    match = REPORT_LINE.search(result.stdout)
    if not match:
        record["error"] = result.stdout[-1500:]
        return record
    report = json.loads(Path(match[1]).read_text(encoding="utf-8"))
    stages = report["costs"].get("perStage", {})
    record.update({
        "tested": tested(report, entry, args.slack),
        "costs": report["costs"]["total"],
        "execution": stages.get("execution"),
        "gaps": [gap for gap in report.get("analysisCoverage", []) if gap.get("analyzer") == "execution"],
    })
    return record


def summarize(rows):
    scored = [r for r in rows if "error" not in r]
    print(f"\n{len(scored)} cases reviewed, {len(rows) - len(scored)} failed")
    findings = [f for r in scored for f in r["tested"]]
    for matched in (True, False):
        group = [f for f in findings if f["matched"] == matched]
        counts = Counter(f["status"] for f in group)
        rate = counts["reproduced"] / len(group) if group else 0.0
        label = "matched a labelled defect" if matched else "unmatched"
        print(f"{label}: {len(group)} tested, {counts['reproduced']} reproduced ({rate:.0%}), "
              f"{counts['not_reproduced']} not reproduced, {counts['inconclusive']} inconclusive")
    reasons = Counter(f["reason"].split(":")[0][:60] for f in findings if f["status"] == "inconclusive")
    if reasons:
        print("inconclusive, by reason:")
        for reason, count in reasons.most_common(8):
            print(f"  {count:3d}  {reason}")
    stages = [r["execution"] for r in scored if r.get("execution")]
    usd = sum(stage.get("usd") or 0 for stage in stages)
    minutes = sum(stage.get("wallMs", 0) for stage in stages) / 60000
    print(f"execution stage: ${usd:.2f} and {minutes:.1f} min over {len(stages)} reviews")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--autoreview", default="autoreview")
    parser.add_argument("--backend", help="override agents.backend, e.g. claude-code")
    parser.add_argument("--settings", type=Path, help="YAML for the execution section (default: network on)")
    parser.add_argument("--untrusted", action="store_true", help="pass --execute-untrusted (no sandbox here)")
    parser.add_argument("--slack", type=int, default=3)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--only", help="run only fix pairs whose path ends with this suffix, e.g. .go")
    args = parser.parse_args()
    if os.sep in args.autoreview:
        args.autoreview = str(Path(args.autoreview).resolve())
    settings = yaml.safe_load(args.settings.read_text()) if args.settings else DEFAULT_SETTINGS
    commits = full_commits()
    labels = [entry for entry in yaml.safe_load((HERE / "labels.yaml").read_text(encoding="utf-8"))["labels"]
              if entry["kind"] == "fix" and entry["path"].endswith(args.only or "")][: args.limit]
    done = set()
    if args.out.exists():
        done = {(r["repo"], r["commit"], r["path"]) for r in map(json.loads, args.out.read_text().splitlines())}
    with tempfile.TemporaryDirectory() as config_home:
        # autoreview reads execution settings only from the user's config
        # (or the merge base), never from the reviewed commit.
        config = Path(config_home) / "autoreview" / "config.yaml"
        config.parent.mkdir(parents=True)
        config.write_text(yaml.safe_dump({"execution": settings}), encoding="utf-8")
        for entry in labels:
            if (entry["repo"], entry["commit"], entry["path"]) in done:
                continue
            record = run_case(args, commits, entry, config_home)
            with args.out.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record) + "\n")
            statuses = Counter(f["status"] for f in record.get("tested", []))
            print(f"{entry['repo']} {entry['commit']} {entry['path']}: "
                  f"{dict(statuses) if 'tested' in record else 'error'}", flush=True)
    summarize([json.loads(line) for line in args.out.read_text().splitlines()])


if __name__ == "__main__":
    main()
