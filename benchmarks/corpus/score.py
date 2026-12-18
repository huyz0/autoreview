#!/usr/bin/env python3
"""Replay every corpus manifest and report precision and recall per rule family.

Each manifest is replayed with `autoreview rules replay` inside a clone of its
repository (``--workdir/owner__name``, as mine.py and search.py create them,
or fetched here when missing). Snapshot cases review one commit on both sides,
so only their `after` side is counted. Cases whose analysis was incomplete or
failed are reported separately and excluded from the scores, as replay does.

Rule families come from `autoreview rules list`: category plus the first
segment of the subcategory label.
"""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import subprocess
import sys

import yaml

HERE = Path(__file__).parent


def families(binary):
    out = {}
    listing = subprocess.run([binary, "rules", "list"], check=True, text=True, stdout=subprocess.PIPE).stdout
    for row in listing.splitlines():
        rule, category, _kind, subcategory = (row.split("\t") + ["", "", ""])[:4]
        top = subcategory.split(".")[0] if subcategory else ""
        out[rule] = f"{category}/{top}" if top and top != category else category
    return out


def ensure_clone(workdir, slug, commits):
    repo = workdir / slug.replace("/", "__")
    if not repo.exists():
        repo.mkdir(parents=True)
        subprocess.run(["git", "init", "--quiet"], cwd=repo, check=True)
        subprocess.run(["git", "fetch", "--quiet", "--depth=2", f"https://github.com/{slug}.git", *sorted(commits)],
                       cwd=repo, check=True)
    return repo


def replay(binary, repo, manifest):
    result = subprocess.run([binary, "rules", "replay", "--suite", str(manifest.resolve())], cwd=repo, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3600)
    try:
        return json.loads(result.stdout)
    except ValueError:
        sys.exit(f"{manifest.name}: replay produced no report\n{result.stderr[-2000:]}")


def ratio(numerator, denominator):
    return round(numerator / denominator, 3) if denominator else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--autoreview", default="autoreview")
    parser.add_argument("--json", type=Path, help="also write the full result here")
    args = parser.parse_args()
    family_of = families(args.autoreview)
    per_rule = defaultdict(Counter)
    failures = []
    for manifest in sorted((HERE / "manifests").glob("*.yaml")):
        cases = yaml.safe_load(manifest.read_text(encoding="utf-8"))["cases"]
        slug = cases[0]["evidence"]["source"].split("/")[3:5]
        commits = {side["commit"] for case in cases for side in (case["before"], case["after"])}
        repo = ensure_clone(args.workdir, "/".join(slug), commits)
        report = replay(args.autoreview, repo, manifest)
        failures.extend({"manifest": manifest.name, **failure} for failure in report.get("failures", []))
        for case in report["cases"]:
            snapshot = case["evidence"]["rationale"].startswith("snapshot:")
            kind = "snapshot" if snapshot else "fix"
            sides = [case["after"]] if snapshot else [case["before"], case["after"]]
            counts = per_rule[(case["rule"]["tool"], case["rule"]["id"])]
            counts[f"{kind}Cases"] += 1
            for side in sides:
                counts["tp"] += len(side["matchedLines"])
                counts["fp"] += len(side["unexpectedLines"])
                counts["fn"] += len(side["missedLines"])
                counts[f"{kind}Tp"] += len(side["matchedLines"])
                counts[f"{kind}Fp"] += len(side["unexpectedLines"])
                counts[f"{kind}Fn"] += len(side["missedLines"])

    by_family = defaultdict(Counter)
    for (tool, rule), counts in per_rule.items():
        by_family[family_of.get(rule, "unknown")].update(counts)
    total = Counter()
    for counts in per_rule.values():
        total.update(counts)

    def row(name, c):
        return {"name": name, "cases": c["fixCases"] + c["snapshotCases"], "tp": c["tp"], "fp": c["fp"],
                "fn": c["fn"], "precision": ratio(c["tp"], c["tp"] + c["fp"]),
                "recall": ratio(c["tp"], c["tp"] + c["fn"]),
                "fixRecall": ratio(c["fixTp"], c["fixTp"] + c["fixFn"])}

    result = {
        "total": row("all", total),
        "families": sorted((row(name, c) for name, c in by_family.items()), key=lambda r: -r["cases"]),
        "rules": sorted((row(f"{rule} ({tool})", c) for (tool, rule), c in per_rule.items()),
                        key=lambda r: -r["cases"]),
        "failures": failures,
    }
    if args.json:
        args.json.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("| Family | Cases | TP | FP | FN | Precision | Recall |")
    print("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    for r in [result["total"], *result["families"]]:
        fmt = lambda value: "n/a" if value is None else f"{value:.0%}"
        print(f"| {r['name']} | {r['cases']} | {r['tp']} | {r['fp']} | {r['fn']} | {fmt(r['precision'])} | {fmt(r['recall'])} |")
    if failures:
        print(f"\n{len(failures)} case(s) failed or were incomplete and are excluded:")
        for failure in failures:
            print(f"- {failure['manifest']}: {failure['name']}: {failure.get('error', '')[:200]}")


if __name__ == "__main__":
    main()
