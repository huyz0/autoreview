#!/usr/bin/env python3
"""Compare how two versions of autoreview reproduce the same findings with tests.

  shipped_review.py review --repro-only --out first/reviews.jsonl --autoreview old
  shipped_review.py review --repro-only --out old-1/reviews.jsonl --hide . --autoreview old --replay first
  shipped_review.py review --repro-only --out new-1/reviews.jsonl --hide . --autoreview new --replay first
  compare_repro.py --before old-1/reviews.jsonl --after new-1/reviews.jsonl

A few runs of each version tell more, as a model answers differently each time.
Besides the numbers of compare_probes.py, this lists each finding with how often
a test reproduced it and the reasons why not. Those on a control are to be read by hand.
"""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent))
from compare_probes import loaded, parse, print_groups  # noqa: E402
from shipped_review import DIRECTIONS, spent  # noqa: E402


def tested(row):
    """The findings of reviewers that autoreview tried to write a test for."""
    return [finding for finding in row["findings"] if finding["aspect"] != "probe" and finding["status"]]


def reproduced(row):
    return [finding for finding in tested(row) if finding["status"] == "reproduced"]


def results(runs, commit, direction):
    """What the tests of each finding came to in all `runs`. An answer that isn't
    replayed can give a finding another title, so the place names it."""
    found = {}
    for run in runs:
        for finding in tested(run[commit, direction]):
            found.setdefault((f"{finding['path']}:{finding['line']}", finding["title"]), []).append(finding)
    return found


def print_findings(before, after, rows):
    for direction in DIRECTIONS:
        print(f"\nfindings on the {direction}, reproduced before and after:")
        for commit, row in rows.items():
            old, new = (results(runs, commit, direction) for runs in (before, after))
            for key in sorted({*old, *new}):
                counts = [f"{sum(finding['status'] == 'reproduced' for finding in side.get(key, []))} of {len(side.get(key, []))}" for side in (old, new)]
                print(f"  {counts[0]} -> {counts[1]}  {row['repo']} {commit[:10]} {key[0]} {key[1]}")
                for name, side in (("before", old), ("after", new)):
                    for finding in side.get(key, []):
                        if finding["status"] != "reproduced":
                            print(f"      {name}: {finding['status']}, {finding['reason']}"[:300])


def main():
    before, after, rows = loaded(parse(__doc__))
    print_groups(before, after, rows, reproduced)
    for name, runs in (("before", before), ("after", after)):
        reviews = [run[commit, direction] for run in runs for commit in rows for direction in DIRECTIONS]
        asked = sum(row["calls"] - row.get("reused", 0) for row in reviews)
        print(f"\n{name}: {sum(len(tested(row)) for row in reviews)} findings tried, {sum(len(reproduced(row)) for row in reviews)} reproduced, "
              f"{sum(finding['base'] is None for row in reviews for finding in reproduced(row))} of them without a run on the base; "
              f"{asked} calls of the model, ${spent(reviews) / len(reviews):.3f} per review")
        anew = sum(row.get("asked anew", 0) for row in reviews)
        if anew:
            print(f"  NOT THE SAME FINDINGS: {anew} questions of reviewers had no complete answer in the earlier run")
    print_findings(before, after, rows)


if __name__ == "__main__":
    main()
