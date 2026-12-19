#!/usr/bin/env python3
"""Run each candidate's rule on both snapshots and record what it reports.

Input is search.py output. For every hit the probe builds an unlabelled replay
case (before = parent of the fix, after = the fix, no expected lines), runs
`autoreview rules replay` once per repository, and writes the hit back with
``beforeFindings``/``afterFindings`` (reported start lines) or ``error``.
The output is what a person reads when labelling; see README.md.
"""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import subprocess
import tempfile

import yaml


def parent(repo, commit):
    return subprocess.run(["git", "rev-parse", f"{commit}^"], cwd=repo, check=True, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.strip()


def probe(repo, binary, hits):
    cases = []
    for index, hit in enumerate(hits):
        try:
            hit["parent"] = parent(repo, hit["commit"])
        except subprocess.CalledProcessError:
            hit["error"] = "parent outside the shallow history"
            continue
        exists = subprocess.run(["git", "cat-file", "-e", f"{hit['parent']}:{hit['path']}"], cwd=repo,
                                stderr=subprocess.DEVNULL, check=False)
        if exists.returncode:
            hit["error"] = "file added by the fix"
            continue
        cases.append({
            "name": f"probe-{index}", "rule": {"tool": hit["tool"], "id": hit["rule"]},
            "before": {"commit": hit["parent"], "path": hit["path"], "lines": []},
            "after": {"commit": hit["commit"], "path": hit["path"], "lines": []},
        })
    # One failing case aborts a replay run, so run cases one at a time.
    for case in cases:
        hit = hits[int(case["name"].removeprefix("probe-"))]
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as handle:
            yaml.safe_dump({"cases": [case]}, handle)
        result = subprocess.run([binary, "rules", "replay", "--suite", handle.name], cwd=repo, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1800)
        Path(handle.name).unlink()
        try:
            report = json.loads(result.stdout)
        except ValueError:
            hit["error"] = (result.stdout + result.stderr)[-500:]
            continue
        if report.get("failures"):
            hit["error"] = report["failures"][0]["error"][:500]
            continue
        outcome = report["cases"][0]
        hit["beforeFindings"] = outcome["before"]["unexpectedLines"]
        hit["afterFindings"] = outcome["after"]["unexpectedLines"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hits", type=Path)
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--autoreview", default="autoreview")
    args = parser.parse_args()
    grouped = defaultdict(list)
    for line in args.hits.read_text(encoding="utf-8").splitlines():
        hit = json.loads(line)
        grouped[hit["repo"]].append(hit)
    with args.out.open("w", encoding="utf-8") as out:
        for slug, hits in grouped.items():
            probe(args.workdir / slug.replace("/", "__"), args.autoreview, hits)
            for hit in hits:
                out.write(json.dumps(hit) + "\n")
            out.flush()


if __name__ == "__main__":
    main()
