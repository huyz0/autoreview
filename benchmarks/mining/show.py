#!/usr/bin/env python3
"""Print probed candidates for labelling: the fix hunk and each reported line.

Usage: show.py probed.jsonl --workdir DIR [--rule RULE] [--start N] [--count N]
"""

import argparse
import json
import re
from pathlib import Path
import subprocess


def git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, text=True, errors="replace",
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout


def context(repo, commit, path, line, radius=3):
    lines = git(repo, "show", f"{commit}:{path}").splitlines()
    start, end = max(1, line - radius), min(len(lines), line + radius)
    return "\n".join(f"{'>' if n == line else ' '}{n:5} {lines[n - 1][:140]}" for n in range(start, end + 1))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("probed", type=Path)
    parser.add_argument("--workdir", type=Path, required=True)
    parser.add_argument("--rule")
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--count", type=int, default=10)
    parser.add_argument("--max-hunk", type=int, default=40)
    args = parser.parse_args()
    hits = [json.loads(line) for line in args.probed.read_text(encoding="utf-8").splitlines()]
    hits = [(i, h) for i, h in enumerate(hits) if "error" not in h and (not args.rule or h["rule"] == args.rule)]
    for index, hit in hits[args.start:args.start + args.count]:
        repo = args.workdir / hit["repo"].replace("/", "__")
        print(f"=== #{index} {hit['repo']} {hit['rule']} {hit['commit'][:10]} {hit['path']}")
        print(f"    subject: {hit['subject'][:100]}")
        print(f"    before findings {hit['beforeFindings']}  after findings {hit['afterFindings']}")
        patch = git(repo, "show", "--format=", "--unified=2", hit["commit"], "--", hit["path"]).splitlines()
        body, old, new = [], 0, 0
        for line in patch:
            if line.startswith(("diff ", "index ", "--- ", "+++ ")):
                continue
            if line.startswith("@@"):
                old, new = (int(n) for n in re.findall(r"[-+](\d+)", line)[:2])
                body.append(line)
            elif line.startswith("+"):
                body.append(f"      {new:5} {line}")
                new += 1
            elif line.startswith("-"):
                body.append(f"{old:5}       {line}")
                old += 1
            else:
                body.append(f"{old:5} {new:5} {line}")
                old, new = old + 1, new + 1
        print("\n".join(line[:140] for line in body[:args.max_hunk]))
        if len(body) > args.max_hunk:
            print(f"    ... {len(body) - args.max_hunk} more diff lines")
        for side, commit, lines in (("before", hit["parent"], hit["beforeFindings"]),
                                    ("after", hit["commit"], hit["afterFindings"])):
            for line in lines:
                print(f"  -- {side} finding at {line}")
                print(context(repo, commit, hit["path"], line))


if __name__ == "__main__":
    main()
