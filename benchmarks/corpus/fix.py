#!/usr/bin/env python3
"""Measure checked fixes (`autoreview fix` and `apply --check`) on the corpus fix pairs.

Uses the same blind reverse fix pairs as execution.py: the reviewed change
reintroduces a defect a developer later fixed, so the defect's lines and the
developer's own fix (the base commit) are known. Each case is reviewed with
`--execute repro`, then:

- every finding that carries a tool patch (clippy, golangci-lint, an
  ast-grep `fix:`) goes through `apply --check`, to see whether mechanical
  fixes ever break a build;
- the findings nearest the labelled defect (reproduced ones first, at most
  --per-case) go through `autoreview fix`, the model fixer.

Each fix is recorded with its label, attempts, cost, the patch, whether it
touches the labelled lines, and whether it leaves the file exactly as the
developer's fix did. Whether a fix is right needs a person: --labels reads a
YAML list of {repo, commit, finding, correct} entries and the summary counts
wrong `verified` fixes, which decide whether `--fix` can be on by default
(see docs/execution-verified-review.md).

The run stops starting new cases once the reported usage passes --max-usd.
Run it where the configured backend has credentials and the toolchains are
installed, as for execution.py.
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
import time

import yaml

sys.path.insert(0, str(Path(__file__).parent))
from assisted import HERE, REPORT_LINE, blind_pair, clone, full_commits, git, resolve  # noqa: E402
from execution import DEFAULT_SETTINGS, append_record, prefetch_go  # noqa: E402

FIX_COST = re.compile(r"attempts: (\d+)(?:, \$([0-9.]+))?")
PATCH_LINE = re.compile(r"patch: (\S+)")
LABEL_LINE = re.compile(r"label: (\w+)")
TURNED_DOWN = re.compile(r"attempt \d+ turned down: (.*)")
# Lines of a unified diff hunk header: @@ -start,count +start,count @@
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? ", re.M)


def run(command, repo, config_home, timeout):
    return subprocess.run(command, cwd=repo, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          timeout=timeout, env={**os.environ, "XDG_CONFIG_HOME": config_home})


def touched_lines(patch, path):
    """Old-side line ranges the patch changes in `path`."""
    ranges = []
    for section in patch.split("diff --git ")[1:]:
        if f" b/{path}\n" not in section.split("\n", 1)[0] + "\n":
            continue
        for start, count in HUNK.findall(section):
            ranges.append((int(start), int(start) + int(count or 1)))
    return ranges


def same_as_developer(repo, base, path, patch):
    """Whether applying `patch` to head leaves `path` exactly as in base."""
    scratch = Path(tempfile.mkdtemp())
    git(repo, "worktree", "add", "--quiet", "--force", "--detach", str(scratch), "HEAD")
    same = patched_matches(repo, scratch, base, path, patch)
    subprocess.run(["git", "worktree", "remove", "--force", str(scratch)], cwd=repo,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    shutil.rmtree(scratch, ignore_errors=True)
    return same


def patched_matches(repo, scratch, base, path, patch):
    (scratch / "fix.patch").write_text(patch, encoding="utf-8")
    applied = subprocess.run(["git", "apply", "fix.patch"], cwd=scratch, stderr=subprocess.DEVNULL)
    if applied.returncode != 0:
        return False
    wanted = subprocess.run(["git", "show", f"{base}:{path}"], cwd=repo, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL).stdout
    target = scratch / path
    return target.exists() and target.read_bytes() == wanted


def near(finding, entry, slack):
    location = finding["location"]
    line = location["range"]["startLine"]
    return location["path"] == entry["path"] and any(abs(line - labelled) <= slack for labelled in entry["before"])


def fix_targets(report, entry, slack, per_case):
    """Findings for the model fixer: near the labelled defect, reproduced first."""
    def status(finding):
        return ((finding.get("meta") or {}).get("reproduction") or {}).get("status")
    candidates = [f for f in report["findings"] if near(f, entry, slack) and not (f.get("suggestion") or {}).get("patch")]
    def distance(finding):
        line = finding["location"]["range"]["startLine"]
        return min(abs(line - labelled) for labelled in entry["before"])
    candidates.sort(key=lambda f: (status(f) != "reproduced", distance(f), f["severity"] != "high"))
    return candidates[:per_case]


def model_fix(args, case, finding, config_home):
    command = [args.autoreview, "fix", finding["id"], "--no-test"]
    if args.untrusted:
        command.append("--untrusted")
    started = time.monotonic()
    result = run(command, case["repo"], config_home, 3600)
    row = fix_row(finding, result.stdout)
    row["seconds"] = round(time.monotonic() - started, 1)
    patch_path = PATCH_LINE.search(result.stdout)
    if patch_path:
        row.update(compare_patch(args, case, Path(patch_path[1]).read_text(encoding="utf-8")))
    elif result.returncode != 0 and row["label"] == "no_fix":
        row["error"] = result.stdout[-800:]
    return row


def fix_row(finding, out):
    """What `autoreview fix` printed, as a record."""
    cost = FIX_COST.search(out)
    label = LABEL_LINE.search(out)
    reproduction = (finding.get("meta") or {}).get("reproduction") or {}
    return {
        "finding": finding["id"], "title": finding.get("title"), "kind": finding["source"].get("kind"),
        "line": finding["location"]["range"]["startLine"], "reproduced": reproduction.get("status") == "reproduced",
        "label": label[1] if label else "no_fix", "attempts": int(cost[1]) if cost else 0,
        "usd": float(cost[2]) if cost and cost[2] else 0.0, "turnedDown": TURNED_DOWN.findall(out),
    }


def compare_patch(args, case, patch):
    """How a model's patch relates to the labelled defect and the developer's fix."""
    entry = case["entry"]
    ranges = touched_lines(patch, entry["path"])
    return {
        "patch": patch,
        "touchesLabelled": any(lo - args.slack <= line <= hi + args.slack
                               for line in entry["before"] for lo, hi in ranges),
        "sameAsDeveloper": same_as_developer(case["repo"], case["base"], entry["path"], patch),
    }


def mechanical_check(args, repo, finding, config_home):
    command = [args.autoreview, "apply", finding["id"], "--check"]
    if args.untrusted:
        command.append("--untrusted")
    result = run(command, repo, config_home, 1800)
    # apply writes an accepted patch to the working tree; put it back.
    git(repo, "checkout", "--quiet", "--", ".")
    git(repo, "clean", "--quiet", "-fd")
    failed = re.search(r"✗ (\w[\w ]*?)\s{2,}", result.stdout)
    return {"finding": finding["id"], "rule": finding["source"].get("ruleId"),
            "tool": finding["source"].get("tool"),
            "label": "rejected" if failed else (LABEL_LINE.search(result.stdout) or [None, "unchecked"])[1],
            "failedCheck": failed[1] if failed else None}


def run_case(args, commits, entry, config_home):
    commit = resolve(commits, entry["repo"], entry["commit"])
    repo = clone(args.workdir, entry["repo"], commit)
    repo, base, reverse = blind_pair(args.workdir, repo, commit)
    record = {"repo": entry["repo"], "commit": entry["commit"], "path": entry["path"], "labelled": entry["before"]}
    if args.prefetch and entry["path"].endswith(".go"):
        record["prefetchError"] = prefetch_go(repo, reverse, entry["path"])
    command = [args.autoreview, "diff", "--base", base, "--head", reverse, "--no-finding-details",
               "--execute", "repro"]
    if args.untrusted:
        command.append("--execute-untrusted")
    result = run(command, repo, config_home, 7200)
    match = REPORT_LINE.search(result.stdout)
    if not match:
        record["error"] = result.stdout[-1500:]
        return record
    report = json.loads(Path(match[1]).read_text(encoding="utf-8"))
    record["reviewUsd"] = report["costs"]["total"].get("usd") or 0.0
    record["mechanical"] = [mechanical_check(args, repo, f, config_home) for f in report["findings"]
                            if (f.get("suggestion") or {}).get("patch") and f["source"].get("kind") == "analyzer"]
    case = {"repo": repo, "base": base, "entry": entry}
    record["fixes"] = [model_fix(args, case, f, config_home)
                       for f in fix_targets(report, entry, args.slack, args.per_case)]
    return record


def spent(rows):
    return sum(r.get("reviewUsd", 0) + sum(f["usd"] for f in r.get("fixes", [])) for r in rows)


def summarize(rows, labels):
    fixes = [dict(f, repo=r["repo"], commit=r["commit"]) for r in rows for f in r.get("fixes", [])]
    print(f"\n{len(rows)} cases, {sum('error' in r for r in rows)} failed reviews, {len(fixes)} model fixes tried")
    summarize_labels(fixes)
    summarize_cost(rows, fixes)
    mechanical = [m for r in rows for m in r.get("mechanical", [])]
    broke = [m for m in mechanical if m["failedCheck"] in ("builds", "existing tests")]
    print(f"mechanical fixes: {len(mechanical)} checked, {len(broke)} broke a build or tests")
    if labels:
        summarize_hand_labels(fixes, labels)


def summarize_labels(fixes):
    counts = Counter(f["label"] for f in fixes)
    print("labels: " + ", ".join(f"{label} {count}" for label, count in counts.most_common()))
    for reproduced in (True, False):
        group = Counter(f["label"] for f in fixes if f["reproduced"] == reproduced)
        print(f"{'reproduced' if reproduced else 'not reproduced'}: {sum(group.values())} tried, "
              f"{group['verified']} verified, {group['builds']} builds, {group['rejected']} rejected")
    usable = [f for f in fixes if f["label"] in ("verified", "builds")]
    touching = sum(f.get("touchesLabelled", False) for f in usable)
    same = sum(f.get("sameAsDeveloper", False) for f in usable)
    print(f"touch the labelled lines: {touching}/{len(usable)} usable fixes; identical to the developer's fix: {same}")


def summarize_cost(rows, fixes):
    verified = sum(f["label"] == "verified" for f in fixes)
    fix_usd = sum(f["usd"] for f in fixes)
    per_fix = f", ${fix_usd / verified:.2f} per verified fix" if verified else ""
    print(f"reported usage: ${spent(rows):.2f} total, ${fix_usd:.2f} on fixes{per_fix}")


def summarize_hand_labels(fixes, labels):
    judged = {(l["repo"], l["commit"], l["finding"]): l["correct"] for l in labels}
    verified = [f for f in fixes if f["label"] == "verified"]
    known = [judged[key] for key in ((f["repo"], f["commit"], f["finding"]) for f in verified) if key in judged]
    print(f"hand-checked verified fixes: {len(known)}/{len(verified)}, wrong: {known.count(False)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--autoreview", default="autoreview")
    parser.add_argument("--settings", type=Path, help="YAML for the execution section (default: network off)")
    parser.add_argument("--prefetch", action="store_true",
                        help="download each Go case's module dependencies before its review")
    parser.add_argument("--untrusted", action="store_true", help="allow builds and tests without a sandbox")
    parser.add_argument("--slack", type=int, default=10)
    parser.add_argument("--per-case", type=int, default=1, help="model fixes per case")
    parser.add_argument("--max-usd", type=float, default=10.0, help="stop starting cases past this reported usage")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--only", help="run only fix pairs whose path ends with this suffix, e.g. .go")
    parser.add_argument("--labels", type=Path, help="YAML list of {repo, commit, finding, correct}")
    parser.add_argument("--summary-only", action="store_true", help="summarize --out without running")
    args = parser.parse_args()
    if os.sep in args.autoreview:
        args.autoreview = str(Path(args.autoreview).resolve())
    labels = yaml.safe_load(args.labels.read_text()) if args.labels else None
    if not args.summary_only:
        run_all(args)
    summarize([json.loads(line) for line in args.out.read_text().splitlines()], labels)


def run_all(args):
    settings = yaml.safe_load(args.settings.read_text()) if args.settings else DEFAULT_SETTINGS
    commits = full_commits()
    entries = [entry for entry in yaml.safe_load((HERE / "labels.yaml").read_text(encoding="utf-8"))["labels"]
               if entry["kind"] == "fix" and entry["path"].endswith(args.only or "")][: args.limit]
    rows = [json.loads(line) for line in args.out.read_text().splitlines()] if args.out.exists() else []
    done = {(r["repo"], r["commit"], r["path"]) for r in rows}
    config_home = tempfile.mkdtemp()
    # Execution settings come only from the user's config (or the merge base).
    config = Path(config_home) / "autoreview" / "config.yaml"
    config.parent.mkdir(parents=True)
    config.write_text(yaml.safe_dump({"execution": settings}), encoding="utf-8")
    for entry in entries:
        if (entry["repo"], entry["commit"], entry["path"]) in done:
            continue
        if spent(rows) >= args.max_usd:
            print(f"stopping: ${spent(rows):.2f} of reported usage reached the ${args.max_usd:.2f} cap")
            break
        record = run_case(args, commits, entry, config_home)
        append_record(args.out, record)
        rows.append(record)
        labels = [f["label"] for f in record.get("fixes", [])]
        print(f"{entry['repo']} {entry['commit']} {entry['path']}: {labels if 'fixes' in record else 'error'} "
              f"(${spent(rows):.2f} so far)", flush=True)
    shutil.rmtree(config_home, ignore_errors=True)


if __name__ == "__main__":
    main()
