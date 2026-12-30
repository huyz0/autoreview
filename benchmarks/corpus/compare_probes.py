#!/usr/bin/env python3
"""Compare probes of two versions of autoreview on the bug fixes of shipped-tests.yaml.

A model answers differently each time, so every version needs a few runs of
`shipped_review.py review --probes-only`, each with --out in a directory of its own:

  compare_probes.py --before old-1/reviews.jsonl old-2/reviews.jsonl --after new-1/reviews.jsonl new-2/reviews.jsonl

It counts how often a probe of a case ends as a finding. On the bug that is
nearly always the bug itself, but not proven here; what is caught on a control
is listed, to be read by hand. Only cases that all runs reviewed in both
directions count. The interval of the difference draws whole repositories again,
as the cases of one are alike, and each case is compared with itself.

Of runs with --models, the findings of Qedo models count as well, but not what else
became of the models.
"""

import argparse
from collections import Counter
from pathlib import Path
import random
import sys

sys.path.insert(0, str(Path(__file__).parent))
from shipped_review import DIRECTIONS, spent  # noqa: E402
from shipped_tests import read  # noqa: E402


def load(path):
    """The reviews of a run that ended, by commit and direction."""
    return {(row["commit"], row["direction"]): row for row in read(path) if "abandoned" not in row and "error" not in row}


def caught(row):
    return [finding for finding in row["findings"] if finding["aspect"] == "probe"]


def shares(runs, commits, direction, caught=caught):
    """For each commit the share of runs in which something was caught."""
    return {commit: sum(bool(caught(run[commit, direction])) for run in runs) / len(runs) for commit in commits}


def mean(values):
    values = list(values)
    return sum(values) / len(values)


def interval(repositories, difference):
    """95% of the mean differences when whole repositories are drawn again."""
    groups = {}
    for commit, value in difference.items():
        groups.setdefault(repositories[commit], []).append(value)
    groups, draw = list(groups.values()), random.Random(1)
    # No draw can show how likely a difference is if there is none.
    if len(groups) < 5 or len(set(difference.values())) == 1:
        return ""
    means = sorted(mean(value for group in draw.choices(groups, k=len(groups)) for value in group) for _ in range(2000))
    return f" ({means[50]:+.0%} to {means[1949]:+.0%})"


def print_group(name, commits, repositories, before, after, caught=caught):
    print(f"\n{name}, {len(commits)} cases")
    for direction in DIRECTIONS:
        old, new = (shares(runs, commits, direction, caught) for runs in (before, after))
        difference = {commit: new[commit] - old[commit] for commit in commits}
        print(f"  something caught on the {direction}: {mean(old.values()):.0%} before, {mean(new.values()):.0%} after, "
              f"{mean(difference.values()):+.0%}{interval(repositories, difference)}")


def print_runs(name, runs, commits):
    rows = [run[commit, direction] for run in runs for commit in commits for direction in DIRECTIONS]
    outcomes = Counter(kind for row in rows for kind, _ in row["probes"])
    base = sum(kind == "dismissed" and "also fails on the base commit" in text for row in rows for kind, text in row["probes"])
    counts = ", ".join(f"{count} {kind}" for kind, count in outcomes.most_common()) or "nothing"
    print(f"\n{name}, what became of the probes: {counts}, {base} of them dismissed as they fail on base; "
          f"{sum(not row['probes'] for row in rows)} reviews without a probe, {sum(bool(row['gaps']) for row in rows)} with a gap; "
          f"${spent(rows) / len(rows):.3f} per review")
    for row in rows:
        for finding in caught(row) if row["direction"] == "control" else []:
            print(f"  on a control: {row['repo']} {row['commit'][:10]} {finding['path']}:{finding['line']} {finding['title']}")


def parse(description):
    parser = argparse.ArgumentParser(description=description, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--before", type=Path, nargs="+", required=True, help="the --out of each run of the old version")
    parser.add_argument("--after", type=Path, nargs="+", required=True, help="the --out of each run of the new version")
    return parser.parse_args()


def loaded(args):
    """The runs before and after, and a row of each case that all of them reviewed in both directions."""
    before, after = ([load(path) for path in paths] for paths in (args.before, args.after))
    everywhere = set.intersection(*(set(run) for run in before + after))
    rows = {commit: before[0][commit, "bug"] for commit, direction in sorted(everywhere) if direction == "bug" and (commit, "control") in everywhere}
    seen = {commit for run in before + after for commit, _ in run}
    print(f"{len(rows)} cases, {len(seen) - len(rows)} left out, as a run has no result for them")
    if not rows:
        raise SystemExit(1)
    return before, after, rows


def print_groups(before, after, rows, caught=caught):
    repositories = {commit: row["repo"] for commit, row in rows.items()}
    print_group("all", list(rows), repositories, before, after, caught)
    for key in ("split", "language"):
        for value in sorted({row[key] for row in rows.values()}):
            print_group(value, [commit for commit, row in rows.items() if row[key] == value], repositories, before, after, caught)


def main():
    before, after, rows = loaded(parse(__doc__))
    print_groups(before, after, rows)
    print_runs("before", before, rows)
    print_runs("after", after, rows)


if __name__ == "__main__":
    main()
