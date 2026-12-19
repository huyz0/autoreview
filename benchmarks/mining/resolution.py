#!/usr/bin/env python3
"""Measure how often authors resolve what Autoreview reports on their pull requests.

For each accepted pull request with at least two commits, the script reviews
the pull request twice against its merge base B:

* first:  B -> the pull request's first commit
* final:  B -> the pull request's last commit

Both reviews use ``--new-findings``, so each lists what the pull request
introduced at that point. A finding from the first review that is gone from
the final one, in a file the author changed in between, counts as
*resolved* when the author edited the flagged lines in between: they changed
that code before merging, without being told. Two other ways a finding can
disappear are counted separately and left out of the rate. *gone-elsewhere*:
the file changed but not on the flagged lines, which is how a duplicate-code
finding vanishes when its other copy is edited. *vanished-untouched*: the
file did not change at all, which only analysis noise can explain.

The resolution rate per rule is resolved / (resolved + persisted). It needs no labels, so it
scales to every repository in ``repos-500.yaml``, and it approximates
precision in the sense that matters to a pull request author: findings that
point at something worth changing. Cursor's Bugbot, Uber's uReview and
ByteDance's BitsAI-CR all optimise a metric of this kind. It is a lower bound
on usefulness, since authors who never saw a finding only fix it by chance;
compare rules with each other and across Autoreview versions, not against 1.

A pull request counts as accepted when its head is on the default branch, or
when a default-branch commit subject ends in ``(#N)`` (squash merges). Pull
request heads are fetched from GitHub's ``refs/pull/N/head``.

Output is one JSON object per pull request, appended to ``--out``. Run with
``--summary`` to print per-rule rates from an existing output file.
"""

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import subprocess
import sys
import threading

import yaml

from mine import REPORT_LINE, clone, git

LOCK = threading.Lock()
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? ", re.MULTILINE)


def default_branch(repo):
    ref = git(repo, "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD", check=False).strip()
    return ref or "origin/main"


def recent_pulls(repo, limit):
    listing = git(repo, "ls-remote", "origin", "refs/pull/*/head")
    pulls = []
    for row in listing.splitlines():
        sha, ref = row.split("\t")
        pulls.append((int(ref.split("/")[2]), sha))
    pulls.sort(reverse=True)
    return pulls[:limit]


def fetch_pulls(repo, pulls):
    specs = []
    for number, _ in pulls:
        specs.append(f"+refs/pull/{number}/head:refs/autoreview-pr/{number}")
    for start in range(0, len(specs), 50):
        subprocess.run(["git", "fetch", "--quiet", "origin"] + specs[start:start + 50], cwd=repo,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1800)


def accepted(repo, branch, number, head):
    on_branch = subprocess.run(["git", "merge-base", "--is-ancestor", head, branch], cwd=repo,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    if on_branch:
        return True
    squashed = git(repo, "log", branch, "-n", "1", "--format=%H", "--fixed-strings",
                   f"--grep=(#{number})", check=False)
    return bool(squashed.strip())


def review(repo, reviewer, base, head):
    """reviewer is (autoreview binary, extra diff arguments)."""
    binary, extra = reviewer
    result = subprocess.run(
        [binary, "diff", "--base", base, "--head", head, "--new-findings", "--no-finding-details"] + extra,
        cwd=repo, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=3600,
    )
    match = REPORT_LINE.search(result.stdout)
    if not match:
        return None, result.stdout[-2000:]
    report = json.loads(Path(match[1]).read_text(encoding="utf-8"))
    return report["findings"], None


def finding_key(finding):
    """Identity that survives line moves: rule (or model aspect), file, and the flagged text."""
    source = finding["source"]
    rule = source.get("ruleId") or f"{source.get('tool')}:{source.get('aspect')}:{finding.get('category')}"
    text = " ".join((finding["location"].get("snippet") or finding.get("message") or "").split())
    return rule, finding["location"]["path"], text


def edited_lines(repo, first, final, path):
    """Line ranges of `path` at `first` that the author changed before `final`."""
    diff = git(repo, "diff", "-U0", first, final, "--", path)
    ranges = []
    for start, count in HUNK.findall(diff):
        start, count = int(start), int(count or 1)
        # A pure insertion (count 0) sits after `start`; count it as touching that line.
        ranges.append((start, start + max(count, 1) - 1))
    return ranges


def compare(repo, first, final, raised, remaining):
    remaining_keys = Counter(finding_key(finding) for finding in remaining)
    edits = {}
    rows = []
    for finding in raised:
        key = finding_key(finding)
        span = finding["location"]["range"]
        low, high = span["startLine"], span.get("endLine") or span["startLine"]
        if key[1] not in edits:
            edits[key[1]] = edited_lines(repo, first, final, key[1])
        if remaining_keys[key] > 0:
            remaining_keys[key] -= 1
            outcome = "persisted"
        elif any(start <= high and low <= end for start, end in edits[key[1]]):
            outcome = "resolved"
        elif edits[key[1]]:
            outcome = "gone-elsewhere"
        else:
            outcome = "vanished-untouched"
        rows.append({"rule": key[0], "path": key[1], "line": finding["location"]["range"]["startLine"],
                     "severity": finding.get("severity"), "kind": finding["source"].get("kind"),
                     "outcome": outcome})
    return rows


def skip_reason(repo, branch, number, head, commits):
    if len(commits) < 2:
        return "single commit"
    if not accepted(repo, branch, number, head):
        return "not merged"
    return None


def measure_pull(repo, reviewer, branch, number, head):
    base = git(repo, "merge-base", branch, head).strip()
    commits = git(repo, "rev-list", "--reverse", "--no-merges", f"{base}..{head}").split()
    record = {"pull": number, "base": base, "head": head, "commits": len(commits)}
    reason = skip_reason(repo, branch, number, head, commits)
    if reason:
        return {**record, "skipped": reason}
    first = commits[0]
    raised, error = review(repo, reviewer, base, first)
    remaining, final_error = (None, None) if error else review(repo, reviewer, base, head)
    if error or final_error:
        return {**record, "first": first, "error": error or final_error}
    return {**record, "first": first, "findings": compare(repo, first, head, raised, remaining)}


def summarize(path, by):
    totals = defaultdict(Counter)
    pulls = Counter()
    for line in path.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        pulls["skipped" if "skipped" in row else "failed" if "error" in row else "measured"] += 1
        for finding in row.get("findings", []):
            group = finding["rule"] if by == "rule" else finding.get("kind") or "unknown"
            totals[group][finding["outcome"]] += 1
            totals["(all)"][finding["outcome"]] += 1
    print(f"pull requests: {dict(pulls)}")
    print(f"{by:<48} {'raised':>7} {'resolved':>9} {'rate':>6} {'elsewhere':>10} {'vanished':>9}")
    ordered = sorted(totals.items(), key=lambda item: (item[0] != "(all)", -sum(item[1].values())))
    for group, counts in ordered:
        raised = counts["persisted"] + counts["resolved"]
        rate = f"{counts['resolved'] / raised:.2f}" if raised else "-"
        print(f"{group:<48} {raised:>7} {counts['resolved']:>9} {rate:>6} {counts['gone-elsewhere']:>10} "
              f"{counts['vanished-untouched']:>9}")


def load_done(path):
    if not path.exists():
        return set()
    rows = (json.loads(line) for line in path.read_text(encoding="utf-8").splitlines())
    return {(row["repo"], row["pull"]) for row in rows}


def selected_repos(args):
    repos = yaml.safe_load(args.repos.read_text(encoding="utf-8"))["repositories"]
    if args.only:
        return [entry["repo"] for entry in repos if entry["repo"] in args.only]
    return [entry["repo"] for entry in repos if args.split == "all" or entry.get("split", "train") == args.split]


def measure_repo(args, slug, done):
    reviewer = (args.autoreview, [] if args.assisted else ["--static-only"])
    try:
        repo = clone(args.workdir, slug)
        branch = default_branch(repo)
        pulls = [pull for pull in recent_pulls(repo, args.per_repo) if (slug, pull[0]) not in done]
        fetch_pulls(repo, pulls)
    except subprocess.SubprocessError as error:
        print(f"{slug}: setup failed: {error}", file=sys.stderr)
        return
    print(f"{slug}: {len(pulls)} pull requests", file=sys.stderr, flush=True)

    def work(pull):
        number, _ = pull
        try:
            head = git(repo, "rev-parse", f"refs/autoreview-pr/{number}").strip()
            record = measure_pull(repo, reviewer, branch, number, head)
        except Exception as error:  # keep measuring; the record shows the failure
            record = {"pull": number, "error": repr(error)}
        with LOCK, args.out.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"repo": slug, **record}) + "\n")

    with ThreadPoolExecutor(args.jobs) as pool:
        list(pool.map(work, pulls))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repos", type=Path, default=Path(__file__).with_name("repos-500.yaml"))
    parser.add_argument("--split", choices=["train", "validation", "all"], default="train")
    parser.add_argument("--workdir", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--autoreview", default="autoreview")
    parser.add_argument("--per-repo", type=int, default=20, help="most recent pull requests to consider")
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--only", nargs="*", help="limit to these owner/name slugs")
    parser.add_argument("--assisted", action="store_true",
                        help="review with models enabled instead of --static-only")
    parser.add_argument("--summary", action="store_true", help="print per-rule rates from --out and exit")
    parser.add_argument("--by", choices=["rule", "kind"], default="rule")
    args = parser.parse_args()

    if args.summary:
        summarize(args.out, args.by)
        return
    if not args.workdir:
        parser.error("--workdir is required unless --summary is given")
    args.workdir.mkdir(parents=True, exist_ok=True)
    done = load_done(args.out)
    for slug in selected_repos(args):
        measure_repo(args, slug, done)


if __name__ == "__main__":
    main()
