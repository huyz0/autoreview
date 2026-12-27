#!/usr/bin/env python3
"""Judge the fixes of `shipped_review.py review --fixes` by the tests that shipped.

Neither the fixer nor the model that wrote its test has seen these tests: they
came with the developer's own fix. So a fix that autoreview calls `verified` and
that fails them is a wrong promise, unless its finding is about another defect.

  judge   applies each suggested patch to the project with the bug and runs the
          files of the shipped tests there, without any model. Writes one JSON
          line for each case. It goes on where it stopped. To judge a case
          again, after another review of it, delete its line.
  score   prints how often a fix with each label passes them, and lists those
          that don't, for reading.
"""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import sys
import tempfile

import yaml

sys.path.insert(0, str(Path(__file__).parent))
from assisted import HERE, append_record  # noqa: E402
from shipped_review import files_dir, print_missing, reviewed  # noqa: E402
from shipped_tests import FAILURES, INSTALL, RUN, Sandbox, checkout, clone, files_of, message, read, run, sides, test_files, tree  # noqa: E402


def suggested(args, row):
    """The findings of a model in the review `row`, with what was said about their fixes."""
    report = json.loads((files_dir(args.out.resolve().parent, row, "bug") / "report.json").read_text(encoding="utf-8")) or {"findings": []}
    for finding in report["findings"]:
        if finding["source"]["kind"] != "agent":
            continue
        meta, suggestion = finding.get("meta") or {}, finding.get("suggestion") or {}
        fix = meta.get("fixVerification") or {}
        yield {
            "id": finding["id"], "title": finding["title"], "place": f"{finding['location']['path']}:{finding['location']['range']['startLine']}",
            "reproduced": (meta.get("reproduction") or {}).get("status"), "label": fix.get("label"), "rounds": fix.get("rounds"),
            "checks": [f"{check['kind']}: {check['status']} {check.get('detail', '')}"[:300] for check in fix.get("checks", [])],
            "patch": suggestion.get("patch"),
        }


def with_patch(repo, start, patch):
    """The tree `start` with `patch`. In the clone, not in the project, where
    strangers' code ran and can have left settings for git that name programs."""
    with tempfile.TemporaryDirectory() as scratch:
        place = {**os.environ, "GIT_INDEX_FILE": f"{scratch}/index"}
        run(["git", "read-tree", start], repo, place)
        run(["git", "apply", "--cached", "--whitespace=nowarn", "-"], repo, place, given=patch.encode("utf-8"))
        return run(["git", "write-tree"], repo, place).decode().strip()


def judge(args, case, row):
    """The findings of a review, each with what the shipped tests say about its patch."""
    findings = list(suggested(args, row))
    if not any(finding["patch"] for finding in findings):
        return findings
    repo = clone(args.workdir, case["repo"], args.depth, case["commit"])
    record = files_of(repo, case)
    good, bad = sides(repo, record, tree(repo, record["parent"], record["commit"], [path for _, path in record["tests"]]))
    with tempfile.TemporaryDirectory(dir=args.workdir) as scratch:
        directory = Path(scratch).resolve() / "project"
        sandbox = Sandbox(directory, args.workdir.resolve() / "caches" / case["repo"].replace("/", "__"))

        def results(wanted):
            checkout(repo, wanted, directory)
            found, output, ended = RUN[case["language"]](sandbox, [path for path in test_files(record) if (directory / path).is_file()])
            if not ended:
                raise ValueError(f"the tests ran out of time: {output[-1000:]}")
            return found, output

        checkout(repo, bad, directory)
        problem = INSTALL[case["language"]](sandbox, test_files(record))
        if problem:
            raise ValueError(f"can't be installed: {problem[-1000:]}")
        (fixed, output), (buggy, _) = results(good), results(bad)
        if not fixed.get(case["shows"]) or buggy.get(case["shows"]) is not False:
            raise ValueError(f"the shipped test doesn't show the bug here: {output[-1000:]}")
        for finding in findings:
            if not finding["patch"]:
                continue
            try:
                wanted = with_patch(repo, bad, finding["patch"])
            except FAILURES as error:
                finding["shipped"] = f"can't be applied: {message(error)[-500:]}"
                continue
            try:
                found, output = results(wanted)
            except ValueError as error:
                finding["shipped"] = f"no result: {error}"
                continue
            finding["shipped"] = "passed" if found.get(case["shows"]) else "failed"
            finding["broken"] = sorted(name for name, passed in fixed.items() if passed and buggy.get(name) and not found.get(name))
            finding["output"] = "" if finding["shipped"] == "passed" and not finding["broken"] else output[-3000:]
    return findings


def judge_all(args):
    cases = {case["commit"]: case for case in yaml.safe_load(args.cases.read_text(encoding="utf-8"))["cases"]}
    done = {row["commit"] for row in read(args.judged) if "error" not in row}
    for row in reviewed(args):
        if row["direction"] != "bug" or row["commit"] in done:
            continue
        case = cases[row["commit"]]
        try:
            if "error" in row:
                raise ValueError(f"the review failed: {row['error']}")
            result = {"findings": judge(args, case, row)}
        except (ValueError, *FAILURES) as error:
            result = {"error": message(error)[-1500:]}
        append_record(args.judged, {key: case[key] for key in ("repo", "language", "commit", "bug")} | result)
        states = ", ".join(f"{finding['label']} {finding.get('shipped', 'no patch')}" for finding in result.get("findings", []))
        print(f"{case['repo']} {case['commit'][:10]}: {result.get('error', states or 'no findings')[:200]}", flush=True)


def score(args):
    # The last try of a case counts.
    judged = {row["commit"]: row for row in read(args.judged)}
    reviews = {row["commit"] for row in reviewed(args) if row["direction"] == "bug"}
    rows = [row for commit, row in judged.items() if commit in reviews]
    failed = [row for row in rows if "error" in row]
    findings = [(row, finding) for row in rows for finding in row.get("findings", [])]
    print(f"{len(reviews)} cases, {len(reviews) - len(rows)} not judged yet, {len(failed)} failed, {sum(row.get('findings') == [] for row in rows)} without a finding")
    for row in failed:
        print(f"  failed: {row['repo']} {row['commit'][:10]} {row['error'][:200]}")
    solved = sum(any(finding["label"] in ("verified", "builds") and finding.get("shipped") == "passed" for finding in row.get("findings", [])) for row in rows)
    print(f"{solved} with a fix labelled `verified` or `builds` that passes the shipped test\n")
    print_missing(args)
    table = Counter((str(finding["label"]), finding.get("shipped", "no patch").split(":")[0], bool(finding.get("broken"))) for _, finding in findings)
    for (label, shipped, broken), count in sorted(table.items()):
        print(f"{label:10} {shipped:18} {'breaks others' if broken else '':14} {count}")
    for row, finding in findings:
        if finding.get("shipped") != "passed" or finding.get("broken"):
            print(f"\n{row['repo']} {row['commit'][:10]} {finding['id']} {finding['label']}, {finding.get('shipped', 'no patch')}, breaks {finding.get('broken', [])[:5]}"
                  f"\n  the bug:     {row['bug']}\n  the finding: {finding['title']} ({finding['place']}, {finding['reproduced']})")
            for check in finding["checks"]:
                print(f"    {check}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("step", choices=("judge", "score"))
    parser.add_argument("--out", type=Path, required=True, help="the JSON lines that shipped_review.py wrote")
    parser.add_argument("--judged", type=Path, required=True, help="the JSON lines of `judge`")
    parser.add_argument("--cases", type=Path, default=HERE / "shipped-tests.yaml")
    parser.add_argument("--workdir", type=Path, help="clones and caches, can be that of shipped_review.py")
    parser.add_argument("--depth", type=int, default=400)
    parser.add_argument("--only", default="", help="only repositories with this in their name")
    args = parser.parse_args()
    args.fixes = True  # What print_missing goes by.
    if args.step == "judge" and not args.workdir:
        parser.error("judge needs --workdir")
    {"judge": judge_all, "score": score}[args.step](args)


if __name__ == "__main__":
    main()
