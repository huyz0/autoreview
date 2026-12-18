#!/usr/bin/env python3
"""Sample snapshot findings for labelling, one (rule, file) unit at a time.

Replay scores every finding of a rule in a labelled file, so the unit of
labelling is a rule in a file: all of that rule's findings in the file are
printed together with their source context. Sampling is seeded and takes at
most --per-rule files per rule, spread across repositories, so that a rule
that fires thousands of times in one project does not dominate.
"""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import random
import subprocess


def source(repo, commit, path):
    return subprocess.run(["git", "show", f"{commit}:{path}"], cwd=repo, text=True, errors="replace",
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.splitlines()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshots", type=Path)
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--per-rule", type=int, default=2)
    parser.add_argument("--seed", type=int, default=20261217)
    parser.add_argument("--rules", nargs="*")
    parser.add_argument("--skip", type=int, default=0)
    parser.add_argument("--count", type=int, default=15)
    parser.add_argument("--radius", type=int, default=3)
    parser.add_argument("--max-per-file", type=int, default=6)
    parser.add_argument("--list", action="store_true", help="print units as JSON instead of source")
    args = parser.parse_args()
    units = defaultdict(lambda: defaultdict(list))
    meta = {}
    for line in args.snapshots.read_text(encoding="utf-8").splitlines():
        snapshot = json.loads(line)
        meta[snapshot["repo"]] = snapshot
        for finding in snapshot["findings"]:
            units[(finding["tool"], finding["rule"])][(snapshot["repo"], finding["path"])].append(finding)
    rng = random.Random(args.seed)
    chosen = []
    for key in sorted(units):
        if args.rules and key[1] not in args.rules:
            continue
        files = sorted(units[key])
        rng.shuffle(files)
        # Replay scores every finding in a labelled file, so prefer files whose
        # findings can all be read; fall back to busier files only if needed.
        files.sort(key=lambda unit: len(units[key][unit]) > args.max_per_file)
        seen_repos, picked = set(), []
        for repo, path in files:  # prefer distinct repositories
            if repo not in seen_repos:
                picked.append((repo, path))
                seen_repos.add(repo)
            if len(picked) == args.per_rule:
                break
        chosen.extend((key, unit) for unit in picked)
    if args.list:
        for key, (repo, path) in chosen:
            print(json.dumps({"tool": key[0], "rule": key[1], "repo": repo, "path": path,
                              "commit": meta[repo]["commit"],
                              "lines": sorted({f["line"] for f in units[key][(repo, path)]})}))
        return
    for index, (key, (repo, path)) in enumerate(chosen[args.skip:args.skip + args.count], args.skip):
        findings = units[key][(repo, path)]
        lines = source(args.workdir / repo.replace("/", "__"), meta[repo]["commit"], path)
        print(f"=== U{index} {key[1]} ({key[0]}) {repo} {path}")
        print(f"    {findings[0]['message'][:200]}")
        for line in sorted({f["line"] for f in findings}):
            start, end = max(1, line - args.radius), min(len(lines), line + args.radius)
            for number in range(start, end + 1):
                print(f"{'>' if number == line else ' '}{number:5} {lines[number - 1][:130]}")
            print("    --")


if __name__ == "__main__":
    main()
