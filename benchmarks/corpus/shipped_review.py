#!/usr/bin/env python3
"""Measure `--execute repro,probe` on the bug fixes of shipped-tests.yaml.

Every fix is reviewed in both directions by a real model: the change that
brings the bug in, and the fix itself as the control. A reviewer that confirms
as much on the control as on the bug tells nothing, so `score` always prints
both.

  review    reviews the cases in random order, both directions of a case one
            after the other, and writes one JSON line for each direction. It
            goes on where it stopped. Delete a line to do it again.
  template  writes the findings that nobody has judged yet as YAML, without
            what the tests said about them. A person fills in `verdict`: `bug`
            (the bug that the fix removes), `other` (another real defect),
            `wrong` (a false alarm), or null (can't tell).
  score     prints the results, with the verdicts of --labels

The model sees the project and its two commits. bwrap hides --workdir, --out
and this repository from it, where the fixes and their tests are. It needs
`claude` signed in. The files of a review (report, output, all that the model
answered) are kept in --out's directory under `files`.
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import sys
import tempfile
import threading
import time

import yaml

sys.path.insert(0, str(Path(__file__).parent))
from assisted import HERE, append_record  # noqa: E402
from execution import execution_gaps  # noqa: E402
from shipped_tests import FAILURES, INSTALL, Sandbox, clone, files_of, message, read, sides  # noqa: E402
from stand_in import review, two_commits, write_programs  # noqa: E402

DIRECTIONS = ("bug", "control")
VERDICTS = ("bug", "other", "wrong", None)
# autoreview can't run their tests, see "Fixes that shipped a test" in the README.
CANT_RUN = {"pytest-dev/pytest"}
PROBE = re.compile(r"^    (?:✓|·|\?) (caught|passed|dismissed|inconclusive): (.*)$", re.M)

# Starts the model's program where the answers can't be seen, and keeps what it says.
RECORDER = f"#!{sys.executable} -I" + r'''
import os, subprocess, sys, time
real, hidden, project, calls = SETTINGS
command = ["bwrap", "--die-with-parent", "--dev-bind", "/", "/"]
for path in hidden:
    command += ["--tmpfs", path]
command += ["--bind", project, project, "--chdir", os.getcwd(), real, *sys.argv[1:]]
with open(f"{calls}/{time.time_ns()}-{os.getpid()}.jsonl", "wb") as log:
    model = subprocess.Popen(command, stdout=subprocess.PIPE)
    for line in model.stdout:
        log.write(line)
        log.flush()
        sys.stdout.buffer.write(line)
        sys.stdout.buffer.flush()
sys.exit(model.wait())
'''


class Unreachable(Exception):
    """The model gave no answer for a reason that isn't in the case, such as a usage limit."""


def load_cases(args):
    """The cases of shipped-tests.yaml with their files, in random order."""
    cases = yaml.safe_load(args.cases.read_text(encoding="utf-8"))["cases"]
    cases = [case for case in cases if case["repo"] not in CANT_RUN and args.only in case["repo"]]
    random.Random(args.seed).shuffle(cases)
    return cases[: args.limit]


def answers(calls):
    """The last event of each call of the model that ended."""
    found = []
    for path in sorted(calls.glob("*.jsonl")):
        events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.startswith('{"') and line.endswith("}")]
        found += [event for event in events if event.get("type") == "result"][-1:]
    return found


def hidden_dirs(args):
    """Where the fixes, their tests and earlier results are."""
    return [str(args.workdir.resolve()), str(args.out.resolve().parent), str(HERE.resolve().parents[1])]


def files_dir(args, case, direction):
    return args.out.resolve().parent / "files" / f"{case['repo'].replace('/', '__')}-{case['commit'][:10]}-{direction}"


def cost(calls):
    return sum(call.get("total_cost_usd") or 0.0 for call in calls)


def spent(rows):
    return sum(row["usd"] for row in rows)


def kept(finding):
    """What `score` and `template` need of a finding."""
    tested = (finding.get("meta") or {}).get("reproduction") or {}
    return {
        "id": finding["id"], "kind": finding["source"]["kind"], "aspect": finding["source"].get("aspect"),
        "severity": finding["severity"], "confidence": finding["confidence"], "title": finding.get("title"), "message": finding["message"],
        "path": finding["location"]["path"], "line": finding["location"]["range"]["startLine"],
        "status": tested.get("status"), "reason": tested.get("reason"),
        "head": (tested.get("head") or {}).get("outcome"), "base": (tested.get("base") or {}).get("outcome"),
        "test": (tested.get("test") or {}).get("code"),
    }


def review_direction(args, case, direction, lock):
    """One review as a record. Raises Unreachable, with what it cost, if the model can't be reached."""
    started = time.monotonic()
    result = {key: case[key] for key in ("repo", "language", "split", "commit")}
    result.update(direction=direction, usd=0.0)
    files = files_dir(args, case, direction)
    shutil.rmtree(files, ignore_errors=True)
    (files / "calls").mkdir(parents=True)
    with tempfile.TemporaryDirectory(dir=args.workdir) as scratch:
        project = Path(scratch).resolve() / "project"
        with lock:
            repo = clone(args.workdir, case["repo"], args.depth, case["commit"])
            record = files_of(repo, case)
            good, bad = sides(repo, record, record["parent"])
            commits = two_commits(repo, (good, bad) if direction == "bug" else (bad, good), project)
            caches = args.workdir.resolve() / "caches" / case["repo"].replace("/", "__")
            problem = INSTALL[case["language"]](Sandbox(project, caches), [path for _, path in record["tests"]])
        if problem:
            return {**result, "error": f"can't be installed: {problem[-1500:]}"}
        # They can name programs to start and a place to push to.
        if os.path.lexists(project / ".autoreview"):
            return {**result, "error": "brings its own settings for autoreview"}
        settings = (args.claude, hidden_dirs(args), str(project), str(files / "calls"))
        write_programs(project.parent / "bin", RECORDER.replace("SETTINGS", repr(settings)))
        report, output = review(args, project, commits, caches, ["--tier", "deep", "--execute", "repro,probe"], timeout=7200)
    (files / "output.txt").write_text(output, encoding="utf-8")
    (files / "report.json").write_text(json.dumps(report), encoding="utf-8")
    calls = answers(files / "calls")
    # An error with the subtype of a success is one of the service: a limit, the sign-in, the network.
    broken = [call for call in calls if call.get("is_error") and call.get("subtype") == "success"]
    result.update(usd=cost(calls), calls=len(calls), broken=len(broken), seconds=round(time.monotonic() - started))
    # What stops the model stops it for good. One failure among answers is part of the result.
    if not calls or calls[-1] in broken:
        raise Unreachable(str(calls[-1].get("result")) if calls else output[-1500:], result)
    if not report:
        return {**result, "error": output[-1500:]}
    return {**result, "findings": [kept(finding) for finding in report["findings"]], "probes": PROBE.findall(output.partition("\n  probe: ")[2]),
            "gaps": execution_gaps(report)}


class Run:
    """The state that the parallel reviews share."""

    def __init__(self, args):
        self.args, self.lock = args, threading.Lock()
        # Why no more cases are started, and whether those that run have to end too.
        self.stopped, self.broken = None, False
        self.rows = read(args.out)
        self.repositories = {}

    def add(self, row):
        with self.lock:
            append_record(self.args.out, row)
            self.rows.append(row)
            state = row.get("abandoned") or row.get("error") or ", ".join(
                f"{count} {status}" for status, count in Counter(finding["status"] or "untested" for finding in row["findings"]).items())
            print(f"{row['repo']} {row['commit'][:10]} {row['direction']}: {(state or 'no findings')[:200]} "
                  f"(${row['usd']:.2f}, ${spent(self.rows):.2f} so far)", flush=True)

    def left(self, case):
        """The directions of `case` to review, none once the run has to stop."""
        with self.lock:
            done = {row["direction"] for row in self.rows if (row["repo"], row["commit"]) == (case["repo"], case["commit"]) and "abandoned" not in row}
            directions = [direction for direction in DIRECTIONS if direction not in done]
            if directions and not self.stopped and spent(self.rows) >= self.args.max_usd:
                self.stopped = f"${spent(self.rows):.2f} of ${self.args.max_usd:.2f} are used"
            return [] if self.stopped else directions

    def pair(self, case):
        directions = self.left(case)
        random.Random(case["commit"]).shuffle(directions)
        with self.lock:
            lock = self.repositories.setdefault(case["repo"], threading.Lock())
        for direction in directions:
            if self.broken:
                return
            try:
                self.add(review_direction(self.args, case, direction, lock))
            except Unreachable as error:
                why, row = error.args
                self.stopped, self.broken = f"the model can't be reached: {why}", True
                self.add({**row, "abandoned": why})
            except FAILURES as error:
                self.add({**{key: case[key] for key in ("repo", "language", "split", "commit")}, "direction": direction,
                          "usd": cost(answers(files_dir(self.args, case, direction) / "calls")), "error": message(error)[-1500:]})
            except Exception as error:
                self.stopped, self.broken = f"unexpected: {error}", True
                raise


def review_all(args):
    args.autoreview = str(Path(shutil.which(args.autoreview) or args.autoreview).resolve())
    args.claude = str(Path(shutil.which(args.claude) or args.claude).resolve())
    args.workdir.mkdir(parents=True, exist_ok=True)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    if any(needed.is_relative_to(path) for path in map(Path, hidden_dirs(args)) for needed in (Path.home() / ".claude", Path(args.claude))):
        raise SystemExit("--workdir and --out's directory are hidden from the model's program, so they can't hold it or ~/.claude")
    run = Run(args)
    with ThreadPoolExecutor(args.jobs) as pool:
        # Reads the results, so that an unexpected error shows.
        list(pool.map(run.pair, load_cases(args)))
    if run.stopped:
        print(f"stopped: {run.stopped}")


def key_of(row, finding):
    return f"{row['repo']}@{row['commit'][:10]}/{row['direction']}/{finding['id']}"


def reviewed(args):
    """The rows of reviews that ended, the abandoned ones left out."""
    return [row for row in read(args.out) if "abandoned" not in row]


def verdicts(args):
    found = {}
    for entry in (yaml.safe_load(args.labels.read_text(encoding="utf-8")) or []) if args.labels else []:
        if entry["verdict"] not in VERDICTS:
            raise SystemExit(f"{entry['finding']}: {entry['verdict']} is not one of {VERDICTS}")
        found[entry["finding"]] = entry["verdict"]
    return found


def template(args):
    known = verdicts(args)
    bugs = {case["commit"]: case["bug"] for case in yaml.safe_load(args.cases.read_text(encoding="utf-8"))["cases"]}
    entries = [{"finding": key_of(row, finding), "fixed_bug": bugs[row["commit"]], "place": f"{finding['path']}:{finding['line']}",
                "title": finding["title"], "message": finding["message"], "verdict": None}
               for row in reviewed(args) for finding in row.get("findings", []) if finding["kind"] == "agent" and key_of(row, finding) not in known]
    # Those of a case are apart, in an order that tells nothing.
    entries.sort(key=lambda entry: hashlib.sha256(entry["finding"].encode()).hexdigest())
    print(yaml.safe_dump(entries, sort_keys=False, allow_unicode=True, width=120), end="")


def facts(pair, known):
    """What `score` counts about the two reviews of a case, each as a yes or no."""
    found = {}
    for direction, row in pair.items():
        findings = [{**finding, "verdict": known.get(key_of(row, finding), "unread")} for finding in row.get("findings", []) if finding["kind"] == "agent"]
        confirmed = [finding for finding in findings if finding["status"] == "reproduced"]
        failed = [finding for finding in findings if finding["status"] != "reproduced" and (finding["head"], finding["base"]) == ("failed", "passed")]
        found.update({
            f"{direction} finding": bool(findings),
            f"{direction} confirmed": bool(confirmed),
            f"{direction} confirmed without a run on the base": any(finding["base"] is None for finding in confirmed),
            f"{direction} refused by the judge": bool(failed) or any(kind == "dismissed" and "— judge:" in text for kind, text in row.get("probes", [])),
            f"{direction} error": "error" in row,
            f"{direction} gap": bool(row.get("gaps")),
            f"{direction} unread": any(finding["verdict"] == "unread" for finding in findings),
            **{f"{direction} found {verdict}": any(finding["verdict"] == verdict for finding in findings) for verdict in ("bug", "wrong")},
            **{f"{direction} confirmed {verdict}": any(finding["verdict"] == verdict for finding in confirmed) for verdict in ("bug", "wrong")},
        })
    return found


def interval(cases, name):
    """95% of the rates of `name` when whole repositories are drawn again, as the
    cases of one are alike."""
    groups = {}
    for repo, found in cases:
        groups.setdefault(repo, []).append(found[name])
    groups, draw, rates = list(groups.values()), random.Random(1), []
    for _ in range(2000):
        drawn = [value for group in draw.choices(groups, k=len(groups)) for value in group]
        rates.append(sum(drawn) / len(drawn))
    rates.sort()
    return rates[50], rates[1949]


def rate(cases, name):
    count = sum(found[name] for _, found in cases)
    low, high = interval(cases, name)
    return f"{count} of {len(cases)} ({count / len(cases):.0%}, {low:.0%} to {high:.0%})"


def score(args):
    rows, known = reviewed(args), verdicts(args)
    pairs = {}
    for row in rows:
        pairs.setdefault((row["repo"], row["commit"]), {})[row["direction"]] = row
    whole = {key: pair for key, pair in pairs.items() if len(pair) == 2}
    if not whole:
        raise SystemExit("no case has been reviewed in both directions")
    cases = [(repo, facts(pair, known)) for (repo, _), pair in whole.items()]
    languages = Counter(pair["bug"]["language"] for pair in whole.values())
    print(f"{len(cases)} cases in both directions ({', '.join(f'{count} {name}' for name, count in sorted(languages.items()))}), "
          f"{len(pairs) - len(whole)} in only one, which are left out")
    print("rates with 95% intervals, drawn by repository\n")
    for title, bug, control in (
            ("the bug is confirmed", "bug confirmed bug", None),
            ("the bug is found, confirmed or not", "bug found bug", None),
            ("something is confirmed", "bug confirmed", "control confirmed"),
            ("something wrong is confirmed", "bug confirmed wrong", "control confirmed wrong"),
            ("something wrong is found, confirmed or not", "bug found wrong", "control found wrong"),
            ("something is found", "bug finding", "control finding"),
            ("confirmed without a run on the base", "bug confirmed without a run on the base", "control confirmed without a run on the base"),
            ("a test failed only on the head, the judge refused", "bug refused by the judge", "control refused by the judge"),
            ("a gap in the tests", "bug gap", "control gap"),
            ("the review failed", "bug error", "control error")):
        print(f"{title}:\n  bug      {rate(cases, bug)}" + (f"\n  control  {rate(cases, control)}" if control else ""))
    table = Counter((found["bug confirmed"], found["control confirmed"]) for _, found in cases)
    print("\nsomething confirmed on: " + ", ".join(
        f"{name} {table[value]}" for name, value in (("only the bug", (True, False)), ("only the control", (False, True)), ("both", (True, True)), ("neither", (False, False)))))
    unread = sum(found["bug unread"] or found["control unread"] for _, found in cases)
    if unread:
        print(f"NOT DONE: {unread} cases have findings that nobody has read, so the rows about the bug and about wrong findings are too low")
    print(f"${spent(read(args.out)):.2f} reported, {sum(row.get('seconds', 0) for row in rows) / 60:.0f} minutes of reviews, "
          f"{sum(row.get('broken', 0) for row in rows)} calls of the model failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("step", choices=("review", "template", "score"))
    parser.add_argument("--out", type=Path, required=True, help="the JSON lines of `review`, in a directory of their own")
    parser.add_argument("--cases", type=Path, default=HERE / "shipped-tests.yaml")
    parser.add_argument("--labels", type=Path, help="YAML that `template` wrote, with the verdicts filled in")
    parser.add_argument("--workdir", type=Path, help="clones and caches, can be that of shipped_tests.py")
    parser.add_argument("--autoreview", default="autoreview")
    parser.add_argument("--claude", default="claude")
    parser.add_argument("--path", default=os.environ["PATH"], help="the PATH that autoreview gets")
    parser.add_argument("--depth", type=int, default=400)
    parser.add_argument("--max-usd", type=float, default=10.0, help="start no case once the reported usage passes this")
    parser.add_argument("--limit", type=int, help="only the first cases of the random order")
    parser.add_argument("--only", default="", help="only repositories with this in their name")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=1, help="cases at the same time; tests have a time limit, so leave cores free")
    args = parser.parse_args()
    if args.step == "review" and not (args.workdir and shutil.which("bwrap")):
        parser.error("review needs --workdir and bubblewrap (bwrap)")
    {"review": review_all, "template": template, "score": score}[args.step](args)


if __name__ == "__main__":
    main()
