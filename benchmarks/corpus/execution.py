#!/usr/bin/env python3
"""Measure `--execute repro` on the corpus fix pairs.

Uses the same reverse fix pairs as assisted.py: for each `kind: fix` entry in
labels.yaml the reviewed change reintroduces a defect a developer later
fixed, so the defect's lines are known. The review runs with models enabled
and `--execute repro`, and every finding that execution tested is recorded
with its result and whether it matches a labelled defect line (within
--slack lines, same file; 10 by default, because a finding often points at
the call or declaration a few lines from the line the fix changed).

The question this answers is whether reproduction separates real findings
from the rest: if matched findings reproduce much more often than unmatched
ones, a reproduced test is a confidence signal worth acting on.

Run it where the configured backend has credentials and the projects'
toolchains (Go, a JDK, Node) are installed. Results go to --out as JSON
lines, one per case, and a summary is printed. Execution settings come from
--settings (YAML, the `execution` section of autoreview's config). Tests run
with the network off, so dependencies must already be in the local caches:
--prefetch runs `go mod download` for each Go case's module first, outside
the sandbox.
"""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

import yaml

sys.path.insert(0, str(Path(__file__).parent))
from assisted import HERE, REPORT_LINE, blind_pair, clone, full_commits, git, resolve  # noqa: E402

DEFAULT_SETTINGS = {"network": False, "runTimeoutSec": 600, "maxTargets": 5}


def write_config(settings):
    """A temporary XDG_CONFIG_HOME holding `settings` as the execution section.

    autoreview reads execution settings only from the user's config (or the
    merge base), never from the reviewed commit."""
    config_home = tempfile.mkdtemp()
    config = Path(config_home) / "autoreview" / "config.yaml"
    config.parent.mkdir(parents=True)
    config.write_text(yaml.safe_dump({"execution": settings}), encoding="utf-8")
    return config_home


def execution_gaps(report):
    return [gap for gap in report.get("analysisCoverage", []) if gap.get("analyzer") == "execution"]


def go_module_dir(repo, commit, path):
    """The directory of the nearest go.mod above `path` at `commit`, or None."""
    parts = Path(path).parent.parts
    for depth in range(len(parts), -1, -1):
        candidate = "/".join(parts[:depth] + ("go.mod",))
        if subprocess.run(["git", "cat-file", "-e", f"{commit}:{candidate}"], cwd=repo,
                          stderr=subprocess.DEVNULL).returncode == 0:
            return "/".join(parts[:depth])
    return None


def prefetch_go(repo, commit, path):
    """Download a Go case's module dependencies into the module cache, so a
    sandboxed test with no network can build. Returns an error or None."""
    module = go_module_dir(repo, commit, path)
    if module is None:
        return "no go.mod above the file"
    scratch = tempfile.mkdtemp()
    error = download_modules(repo, commit, f"{module}/" if module else "", Path(scratch))
    shutil.rmtree(scratch, ignore_errors=True)
    return error


def download_modules(repo, commit, prefix, scratch):
    for name in ("go.mod", "go.sum"):
        shown = subprocess.run(["git", "show", f"{commit}:{prefix}{name}"], cwd=repo,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if shown.returncode == 0:
            (scratch / name).write_bytes(shown.stdout)
    done = subprocess.run(["go", "mod", "download"], cwd=scratch, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return None if done.returncode == 0 else done.stdout[-500:]


def append_record(out, record):
    with out.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")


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
            "retries": reproduction.get("retries", []),
            "base": (reproduction.get("base") or {}).get("outcome"),
        })
    return rows


def run_case(args, commits, entry, config_home):
    commit = resolve(commits, entry["repo"], entry["commit"])
    repo = clone(args.workdir, entry["repo"], commit)
    repo, base, reverse = blind_pair(args.workdir, repo, commit)
    prefetch_error = prefetch_go(repo, reverse, entry["path"]) if args.prefetch and entry["path"].endswith(".go") else None
    command = [args.autoreview, "diff", "--base", base, "--head", reverse, "--no-finding-details",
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
    if prefetch_error:
        record["prefetchError"] = prefetch_error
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
        "gaps": execution_gaps(report),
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
    retries = Counter(reason for f in findings for reason in f.get("retries", []))
    if retries:
        print("retries: " + ", ".join(f"{reason} {count}" for reason, count in retries.most_common()))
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
    parser.add_argument("--settings", type=Path, help="YAML for the execution section (default: network off)")
    parser.add_argument("--prefetch", action="store_true",
                        help="download each Go case's module dependencies before its review")
    parser.add_argument("--untrusted", action="store_true", help="pass --execute-untrusted (no sandbox here)")
    parser.add_argument("--slack", type=int, default=10,
                        help="lines between a finding and a labelled line that still count as a match")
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
    config_home = write_config(settings)
    for entry in labels:
        if (entry["repo"], entry["commit"], entry["path"]) in done:
            continue
        record = run_case(args, commits, entry, config_home)
        append_record(args.out, record)
        statuses = Counter(f["status"] for f in record.get("tested", []))
        print(f"{entry['repo']} {entry['commit']} {entry['path']}: "
              f"{dict(statuses) if 'tested' in record else 'error'}", flush=True)
    shutil.rmtree(config_home, ignore_errors=True)
    summarize([json.loads(line) for line in args.out.read_text().splitlines()])


if __name__ == "__main__":
    main()
