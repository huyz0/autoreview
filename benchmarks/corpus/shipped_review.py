#!/usr/bin/env python3
"""Measure `--execute repro,probe` on the bug fixes of shipped-tests.yaml.

Every fix is reviewed in both directions by a real model: the change that
brings the bug in, and the fix itself as the control. A reviewer that confirms
as much on the control as on the bug tells nothing, so `score` always prints
both.

  review    reviews the cases in random order, both directions of a case one
            after the other, and writes one JSON line for each direction. It
            goes on where it stopped. To do a direction again, delete its line
            and its verdicts.
  template  writes the findings that nobody has judged yet as YAML, without
            what the tests said about them, but with the direction, which one
            has to know. Whoever reads them replaces `unread`: `bug` (the bug
            that the fix removes), `other` (another real defect), `wrong` (a
            false alarm) or null (can't tell).
  score     prints the results, with the verdicts of --labels

The model sees the project and its two commits. bwrap hides /tmp, --workdir, the
directory of --out and this repository from it, where the fixes, their tests and
other checkouts are. It needs `claude` signed in.

A review in which the model could not be reached, for example because of a usage
limit, does not count: `review` ends with exit code 3 and does it again the next
time. (After Ctrl-C it is 130.) The same goes for a project that can't be
installed and a review that takes hours, though only three in a row end the run.
The files of a review (report, output, all that the model answered) are kept in
--out's directory under `files`.

With --probes-only the model is asked only by the stage that writes and judges
probes. Every other question gets the answer that there is nothing to report,
which costs nothing. compare_probes.py compares such runs.

With --fixes only the changes that bring the bug in are reviewed, with `--execute
repro,fix`. shipped_fixes.py then judges the fixes by the tests that shipped.

With --repro-only no probes are written. compare_repro.py compares such runs.

--replay takes the answers from another run where the question isn't what is compared.
The reviewers get the answers that they gave there to the same questions, and only
the later stages ask the model. So two versions of those stages work on the same
findings. With --probes-only it is the tests that the model wrote first.
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

import yaml

sys.path.insert(0, str(Path(__file__).parent))
from assisted import HERE, append_record  # noqa: E402
from shipped_tests import FAILURES, INSTALL, Sandbox, clone, files_of, message, read, sides, test_files  # noqa: E402
from stand_in import Interrupted, review, two_commits, write_programs  # noqa: E402

DIRECTIONS = ("bug", "control")
VERDICTS = ("bug", "other", "wrong", "unread", None)
# autoreview can't run their tests, see "Fixes that shipped a test" in the README.
CANT_RUN = {"pytest-dev/pytest"}
# What a finding of a probe adds to the risk that the model named before the test ran.
PROBE_RESULT = " A probe test that asserts the intended behavior fails on this change."
# How a call can end without an answer by the program's own limits.
LIMITS = {"error_max_turns", "error_max_budget_usd", "error_max_structured_output_retries"}
# How the instructions of the stage that writes probes begin, see WRITER and JUDGE in execution/probe.rs.
PROBE_STAGE = ("You write minimal, deterministic tests that check whether a code change", "You judge whether a failing test shows")
# The same of the stage that writes models, see CHOOSER and MODELER in execution/probe/models.rs.
MODEL_STAGE = ("You decide whether a code change is worth checking with a model", "You write models of what code has to do", *PROBE_STAGE)
# For --reference: tests with a small second version of the code instead of single examples. Trial only.
REFERENCE_ADVICE = """

For this change, write one test, and write it like this if the changed code keeps state between calls or depends on their order (if it doesn't, answer with an empty list of probes):
- Write a small reference version of the changed code in the project's language, inside of the test: the simplest code that does what the real one has to do, taken from the documentation, the callers, the existing tests and the names, not from what the new code does.
- Write a loop that runs through many short orders of the public calls with few and small arguments: all orders up to a length that ends within some seconds, or random ones from a fixed seed. Run each on a new object of the real code and on the reference, and compare everything that a caller can observe after each call.
- Fail at the first difference, with the order of calls, the expected and the actual value in the message. Name the probe after the kind of bug that it is most likely to find, and give the changed line that is most likely responsible.
"""
# The same for all stages after the reviewers and those who check their findings.
LATER_STAGES = (*PROBE_STAGE, "You write minimal, deterministic regression tests", "You judge whether a failing test demonstrates", "You fix reported bugs")
NO_PROBES = "\n    ? no probes: "
NO_MODEL = "\n    no model: the change has no code of a language that has a driver"
# What became of the question whether the change is worth a model, up to the next stage.
MODEL_NOTE = re.compile(r"^  qedo:  .*\n    (.*)$", re.M)
PROBE = re.compile(r"^    (?:✓|·|\?) (caught|passed|dismissed|inconclusive): (.*)$", re.M)

# Starts the model's program where the answers can't be seen, and keeps what it says.
RECORDER = f"#!{sys.executable} -I" + r'''
import ctypes, glob, hashlib, json, os, subprocess, sys, tempfile, time
# Ends with autoreview, also if that is killed. The model's program ends with this one.
ctypes.CDLL(None).prctl(1, 9)
real, hidden, project, calls, stage, plan, replay, later, advice = SETTINGS
if "--version" in sys.argv:
    sys.exit(subprocess.run([real, "--version"]).returncode)
system = sys.argv[sys.argv.index("--append-system-prompt") + 1]
question = sys.stdin.buffer.read()
if advice and question.startswith(b"You are testing a code change before it lands"):
    question += advice.encode()
# The checkouts have another name in each run.
key = hashlib.sha256((system + question.decode("utf-8", "replace")).replace(os.path.dirname(project), "").encode()).hexdigest()[:20]
log_path = f"{calls}/{time.time_ns()}-{os.getpid()}-{key}.jsonl"
replaying = replay and not system.startswith(later)
for earlier in sorted(glob.glob(f"{glob.escape(replay)}/*-{key}.jsonl")) if replaying else []:
    with open(earlier, "rb") as log:
        lines = log.read().split(b"\n")
    last, answer = {}, []
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        last[event.get("type")] = event
        if event.get("type") not in ("reused", "asked anew", "exit"):
            answer.append(line + b"\n")
    result = last.get("result", {})
    # Not one that failed or was cut off, which says nothing about the case.
    if result.get("subtype") == "success" and not result.get("is_error") and last.get("exit", {}).get("code") == 0:
        with open(log_path, "wb") as log:
            log.write(b'{"type": "reused"}\n' + b"".join(answer) + b'{"type": "exit", "code": 0}\n')
        sys.stdout.buffer.write(b"".join(answer))
        sys.exit(0)
if stage and not system.startswith(stage):
    nothing = "```json\n" + json.dumps({"findings": [], "keep": True, "reason": "not asked"}) + "\n```"
    print(json.dumps({"type": "result", "subtype": "success", "result": nothing, "total_cost_usd": 0.0, "usage": {}}))
    sys.exit(0)
# The first call asks for the tests.
if plan and not os.listdir(calls):
    with open(plan, "rb") as saved:
        answer, _, end = saved.read().rpartition(b'\n{"type": "exit", ')
    with open(log_path, "wb") as log:
        log.write(answer + b'\n{"type": "exit", ' + end)
    sys.stdout.buffer.write(answer)
    sys.stdout.buffer.flush()
    code = json.loads(b"{" + end)["code"]
    sys.exit(code if code >= 0 else 128 - code)
# A new version in the middle of the run could remove this one.
os.environ["DISABLE_AUTOUPDATER"] = "1"
command = ["bwrap", "--die-with-parent", "--unshare-pid", "--dev-bind", "/", "/", "--proc", "/proc"]
for path in hidden:
    command += ["--tmpfs", path]
for path in (project, os.getcwd()):
    command += ["--bind", path, path]
command += ["--chdir", os.getcwd(), real, *sys.argv[1:]]
with open(log_path, "wb") as log, tempfile.TemporaryFile() as given:
    if replaying:
        log.write(b'{"type": "asked anew"}\n')
    given.write(question)
    given.seek(0)
    model = subprocess.Popen(command, stdin=given, stdout=subprocess.PIPE)
    for line in model.stdout:
        log.write(line)
        log.flush()
        sys.stdout.buffer.write(line)
        sys.stdout.buffer.flush()
    code = model.wait()
    # Missing if this program was killed.
    log.write(b'\n{"type": "exit", "code": %d}\n' % code)
sys.exit(code if code >= 0 else 128 - code)
'''


class Abandoned(Exception):
    """The review has no result, for a reason that isn't in the case, such as a usage limit."""


class NotStarted(Exception):
    """The model was never asked, as something before it failed."""


def listed(args):
    cases = yaml.safe_load(args.cases.read_text(encoding="utf-8"))["cases"]
    return [case for case in cases if case["repo"] not in CANT_RUN and args.only in case["repo"]]


def load_cases(args):
    """The cases of shipped-tests.yaml in random order, but first those that are half
    done, and last those that were abandoned so often that they may be the reason."""
    cases = listed(args)
    random.Random(args.seed).shuffle(cases)
    rows = read(args.out)
    half = {row["commit"] for row in rows if "abandoned" not in row}
    abandoned = Counter(row["commit"] for row in rows if "abandoned" in row and not row.get("interrupted"))

    def place(case):
        times = abandoned[case["commit"]]
        return (times if times >= 3 else 0, case["commit"] not in half)

    return sorted(cases[: args.limit], key=place)


def events(path):
    """The events that one call of the model wrote. A line can be cut off."""
    for line in path.read_text(encoding="utf-8", errors="replace").split("\n"):
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict):
            yield event


def calls_of(files):
    """What the calls of the model cost, how many there were, those that ran into the
    program's own limits, and those that failed in any other way.

    Only answers and limits say something about a case. All else can be an outage, also
    a call that autoreview ended because its time was up, as it may have waited for a
    service that was down."""
    logs = sorted((files / "calls").glob("*.jsonl"))
    found = {"usd": 0.0, "calls": len(logs), "reused": 0, "asked anew": 0, "limits": [], "failed": []}
    for path in logs:
        last = {event.get("type"): event for event in events(path)}
        result, code = last.get("result", {}), last.get("exit", {}).get("code")
        for name in ("reused", "asked anew"):
            found[name] += name in last
        if "reused" not in last:
            found["usd"] += result.get("total_cost_usd") or 0.0
        reason = f"{result.get('subtype')}, exit code {code}: {result.get('errors') or result.get('result')}"[:500]
        if result.get("subtype") in LIMITS:
            found["limits"].append(reason)
        elif result.get("subtype") != "success" or result.get("is_error") or code != 0:
            found["failed"].append(reason)
    return found


def hidden_dirs(args):
    """Where the fixes, their tests, earlier results and checkouts of other cases are."""
    paths = {Path(path).resolve() for path in (tempfile.gettempdir(), "/tmp", args.workdir, args.out.resolve().parent, HERE.resolve().parents[1], *args.hide, *filter(None, [args.replay]))}
    # One in another is hidden with it, and is not there any more to mount at.
    return sorted(str(path) for path in paths if not any(path != other and path.is_relative_to(other) for other in paths))


def files_dir(run, case, direction):
    return run / "files" / f"{case['repo'].replace('/', '__')}-{case['commit'][:10]}-{direction}"


def saved_plan(files):
    """The model's first answer in the review to replay. None if it was never asked."""
    if failed := calls_of(files)["failed"]:
        raise NotStarted(f"a call failed in the run to replay: {failed[0]}")
    calls = sorted((files / "calls").glob("*.jsonl"))
    # In a run with all stages others come first. An answer that can't be read is asked for again.
    if calls and not calls_of(files)["limits"] and not any(b"probes" in path.read_bytes() for path in calls[:2]):
        raise NotStarted(f"{calls[0]} has no answer with probes: was that run made with --probes-only?")
    return str(calls[0]) if calls else None


def directions_of(args):
    return DIRECTIONS[:1] if args.fixes else DIRECTIONS


def spent(rows):
    return sum(row["usd"] for row in rows)


def kept(finding):
    """What `score` and `template` need of a finding."""
    tested = (finding.get("meta") or {}).get("reproduction") or {}
    return {
        "id": finding["id"], "kind": finding["source"]["kind"], "aspect": finding["source"].get("aspect"),
        "severity": finding["severity"], "confidence": finding["confidence"], "title": finding.get("title"), "message": finding["message"].split(PROBE_RESULT)[0],
        "path": finding["location"]["path"], "line": finding["location"]["range"]["startLine"],
        "status": tested.get("status"), "reason": tested.get("reason"),
        "head": (tested.get("head") or {}).get("outcome"), "base": (tested.get("base") or {}).get("outcome"),
        "test": (tested.get("test") or {}).get("code"),
    }


def review_direction(run, case, direction, lock):
    """One review as a record. Raises Abandoned if the model can't be reached."""
    args = run.args
    started = time.monotonic()
    result = {key: case[key] for key in ("repo", "language", "split", "commit")}
    result.update(direction=direction, usd=0.0)
    if args.replay:
        result["replayed"] = str(args.replay)
    files = files_dir(args.out.resolve().parent, case, direction)
    shutil.rmtree(files, ignore_errors=True)
    earlier = files_dir(args.replay.resolve(), case, direction) if args.replay else None
    if earlier and not (earlier / "output.txt").is_file():
        raise NotStarted(f"{earlier} holds no review that ended")
    plan = saved_plan(earlier) if earlier and args.probes_only else None
    (files / "calls").mkdir(parents=True)
    with tempfile.TemporaryDirectory(dir=args.workdir, ignore_cleanup_errors=True) as scratch:
        project = Path(scratch).resolve() / "project"
        with lock:
            if run.broken:
                raise Interrupted("the run ended before this began")
            repo = clone(args.workdir, case["repo"], args.depth, case["commit"])
            record = files_of(repo, case)
            good, bad = sides(repo, record, record["parent"])
            commits = two_commits(repo, (good, bad) if direction == "bug" else (bad, good), project)
            caches = args.workdir.resolve() / "caches" / case["repo"].replace("/", "__")
            sandbox = Sandbox(project, caches)
            problem = INSTALL[case["language"]](sandbox, test_files(record))
            if not problem and case.get("prepare"):
                code, text = sandbox.run(case["prepare"], timeout=900)
                problem = None if code == 0 else text
        if problem:
            raise NotStarted(f"can't be installed: {problem[-1400:]}")
        # They can name programs to start and a place to push to.
        if os.path.lexists(project / ".autoreview"):
            raise NotStarted("brings its own settings for autoreview")
        if run.interrupted:
            raise Interrupted("interrupted while installing")
        settings = (args.claude, hidden_dirs(args), str(project), str(files / "calls"), MODEL_STAGE if args.models_only else PROBE_STAGE if args.probes_only else None, plan,
                    str(earlier / "calls") if earlier and not args.probes_only else None, LATER_STAGES, REFERENCE_ADVICE if args.reference else None)
        write_programs(project.parent / "bin", RECORDER.replace("SETTINGS", repr(settings)))
        # autoreview's own limits add up to three hours, if every test takes all of its time.
        stages = "qedo" if args.models_only else "probe" if args.probes_only else "repro,fix" if args.fixes else "repro" if args.repro_only else "repro,probe"
        report, output = review(args, project, commits, caches, ["--tier", "deep", "--execute", stages], timeout=4 * 3600, settings=case.get("execution"))
        (files / "output.txt").write_text(output, encoding="utf-8")
        (files / "report.json").write_text(json.dumps(report), encoding="utf-8")
    result.update(calls_of(files), seconds=round(time.monotonic() - started))
    # A project that doesn't build gets no probes, which is a result.
    if not result["calls"] and not ((args.probes_only or args.models_only) and report and (NO_PROBES in output or NO_MODEL in output)):
        raise NotStarted(output[-1500:])
    if args.replay and args.probes_only and result["calls"] and not plan:
        raise NotStarted("the run to replay never asked the model, so there was nothing to replay")
    # A case that causes one itself is tried again, and in the end listed as not done.
    if result["failed"]:
        raise Abandoned(result["failed"][0])
    if not report:
        return {**result, "error": output[-1500:]}
    gaps = [gap for gap in report.get("analysisCoverage", []) if gap["analyzer"] in ("execution", "verify", "specialists") or gap["analyzer"].startswith("agent:")]
    # Without its answer there is no review, which must not look like one that found nothing.
    for gap in gaps:
        if gap["reason"] == "backend_unavailable":
            raise Abandoned(str(gap.get("detail")))
        if gap["reason"] == "specialist_failed":
            return {**result, "error": f"{gap['analyzer']}: {gap.get('detail')} {result['limits']}"}
    return {**result, "findings": [kept(finding) for finding in report["findings"]], "probes": PROBE.findall(output.partition("\n  qedo: " if args.models_only else "\n  probe: ")[2]),
            "gaps": gaps, **({"model": MODEL_NOTE.findall(output)} if args.models_only else {})}


class Run:
    """The state that the parallel reviews share."""

    def __init__(self, args):
        self.args, self.lock = args, threading.Lock()
        # Why no more cases are started, and whether those that run have to end too.
        self.stopped, self.broken, self.interrupted = None, False, False
        self.rows, self.not_started = read(args.out), 0
        self.repositories = {}

    def add(self, row):
        with self.lock:
            append_record(self.args.out, row)
            self.rows.append(row)
            counts = Counter(finding["status"] or "untested" for finding in row.get("findings", []) if finding["kind"] == "agent")
            state = row.get("abandoned") or row.get("error") or ", ".join(f"{count} {status}" for status, count in counts.items())
            print(f"{row['repo']} {row['commit'][:10]} {row['direction']}: {(state or 'no findings')[:200]} "
                  f"(${row['usd']:.2f}, ${spent(self.rows):.2f} so far)", flush=True)

    def left(self, case):
        """The directions of `case` to review, none once the run has to stop."""
        with self.lock:
            done = {row["direction"] for row in self.rows if (row["repo"], row["commit"]) == (case["repo"], case["commit"]) and "abandoned" not in row}
            directions = [direction for direction in directions_of(self.args) if direction not in done]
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
                self.add(review_direction(self, case, direction, lock))
                self.not_started = 0
            except (Abandoned, Interrupted) as error:
                self.abandon(case, direction, error, stop=True)
            except (NotStarted, *FAILURES) as error:
                self.not_started += 1
                # One can be the project's fault, but hardly three in a row.
                self.abandon(case, direction, error, stop=self.not_started >= 3)
                return
            except Exception as error:
                self.stopped, self.broken = f"unexpected: {error}", True
                raise

    def abandon(self, case, direction, error, stop):
        text = message(error)[-1500:]
        if isinstance(error, Interrupted):
            # The main thread may hear of Ctrl-C a moment later than autoreview.
            time.sleep(1)
        if stop:
            self.stopped, self.broken = self.stopped or text, True
        self.add({**{key: case[key] for key in ("repo", "language", "split", "commit")}, "direction": direction,
                  "usd": calls_of(files_dir(self.args.out.resolve().parent, case, direction))["usd"], "abandoned": text, "interrupted": self.interrupted})


def print_missing(args):
    """Names the cases without a result in both directions."""
    ended = Counter(row["commit"] for row in reviewed(args))
    missing = [f"{case['repo']} {case['commit'][:10]}" for case in listed(args) if ended[case["commit"]] < len(directions_of(args))]
    if missing:
        print(f"NOT DONE: {len(missing)} of {len(listed(args))} cases have no result{' in both directions' * (not args.fixes)} yet: {', '.join(missing)}")


def end_children(pid):
    subprocess.run(["pkill", "-TERM", "-P", pid])


def review_all(args):
    args.autoreview = str(Path(shutil.which(args.autoreview) or args.autoreview).resolve())
    args.claude = str(Path(shutil.which(args.claude) or args.claude).resolve())
    args.workdir.mkdir(parents=True, exist_ok=True)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    if any(needed.is_relative_to(path) for path in map(Path, hidden_dirs(args)) for needed in (Path.home() / ".claude", Path(args.claude))):
        raise SystemExit("--workdir and --out's directory are hidden from the model's program, as is /tmp, so they can't hold it or ~/.claude")
    run = Run(args)
    with ThreadPoolExecutor(args.jobs) as pool:
        # Being ended or losing the terminal is the same as Ctrl-C, unless nohup turned that off.
        for number in (signal.SIGTERM, signal.SIGHUP):
            if signal.getsignal(number) != signal.SIG_IGN:
                signal.signal(number, signal.default_int_handler)
        pairs = [pool.submit(run.pair, case) for case in load_cases(args)]
        try:
            # Without a time limit, Ctrl-C can go unnoticed until a review ends.
            while wait(pairs, timeout=0.3).not_done:
                pass
        except KeyboardInterrupt:
            run.stopped, run.broken, run.interrupted = "interrupted", True, True
            print("stopping the reviews that run", flush=True)
            end_children(str(os.getpid()))
    for pair in pairs:
        # Raises what went wrong unexpectedly.
        pair.result()
    if run.stopped:
        print(f"stopped: {run.stopped}")
    print_missing(args)
    if run.broken:
        raise SystemExit(130 if run.interrupted else 3)


def key_of(row, finding):
    return f"{row['repo']}@{row['commit'][:10]}/{row['direction']}/{finding['id']}"


def reviewed(args):
    """The rows of reviews that ended, the abandoned ones left out."""
    return [row for row in read(args.out) if "abandoned" not in row and args.only in row["repo"]]


def verdicts(args):
    found = {}
    for entry in [entry for path in args.labels for entry in yaml.safe_load(path.read_text(encoding="utf-8")) or []]:
        if entry["verdict"] not in VERDICTS:
            raise SystemExit(f"{entry['finding']}: {entry['verdict']} is not one of {VERDICTS}")
        if entry["verdict"] != "unread":
            found[entry["finding"]] = entry["verdict"]
    return found


def template(args):
    known = verdicts(args)
    bugs = {case["commit"]: case["bug"] for case in yaml.safe_load(args.cases.read_text(encoding="utf-8"))["cases"]}
    entries = [{"finding": key_of(row, finding), "fixed_bug": bugs[row["commit"]], "place": f"{finding['path']}:{finding['line']}",
                "title": finding["title"], "message": finding["message"], "verdict": "unread"}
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
        refused = any(finding["status"] == "not_reproduced" and finding["head"] == "failed" for finding in findings)
        found.update({
            f"{direction} finding": bool(findings),
            f"{direction} confirmed": bool(confirmed),
            f"{direction} confirmed without a run on the base": any(finding["base"] is None for finding in confirmed),
            f"{direction} refused by the judge": refused or any(kind == "dismissed" and "— judge:" in text for kind, text in row.get("probes", [])),
            f"{direction} error": "error" in row,
            f"{direction} inconclusive": any(finding["status"] == "inconclusive" for finding in findings)
            or any(kind == "inconclusive" for kind, _ in row.get("probes", [])),
            f"{direction} limit": bool(row.get("limits")),
            f"{direction} gap": bool(row.get("gaps")),
            f"{direction} unread": any(finding["verdict"] == "unread" for finding in findings),
            **{f"{direction} found {verdict}": any(finding["verdict"] == verdict for finding in findings) for verdict in ("bug", "wrong")},
            **{f"{direction} confirmed {verdict}": any(finding["verdict"] == verdict for finding in confirmed) for verdict in ("bug", "wrong")},
        })
    return found


def interval(cases, name):
    """95% of the rates of `name` when whole repositories are drawn again, as the
    cases of one are alike. None if there are too few of them."""
    groups = {}
    for repo, found in cases:
        groups.setdefault(repo, []).append(found[name])
    groups, draw, rates = list(groups.values()), random.Random(1), []
    if len(groups) < 5:
        return None
    # Draws can't show how rare the other answer is if there is none. This is the
    # rate that would give this result in 1 of 20 tries, with a repository as one try.
    edge = 0.05 ** (1 / len(groups))
    if not any(map(any, groups)):
        return 0.0, 1 - edge
    if all(map(all, groups)):
        return edge, 1.0
    for _ in range(2000):
        drawn = [value for group in draw.choices(groups, k=len(groups)) for value in group]
        rates.append(sum(drawn) / len(drawn))
    rates.sort()
    return rates[50], rates[1949]


def rate(cases, name):
    count = sum(found[name] for _, found in cases)
    limits = interval(cases, name)
    return f"{count} of {len(cases)} ({count / len(cases):.0%}" + (f", {limits[0]:.0%} to {limits[1]:.0%})" if limits else ")")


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
    print("rates with 95% intervals, drawn by repository, none if there are less than 5\n")
    for title, bug, control in (
            ("the bug is confirmed", "bug confirmed bug", None),
            ("the bug is found, confirmed or not", "bug found bug", None),
            ("something is confirmed", "bug confirmed", "control confirmed"),
            ("something wrong is confirmed", "bug confirmed wrong", "control confirmed wrong"),
            ("something wrong is found, confirmed or not", "bug found wrong", "control found wrong"),
            ("something is found", "bug finding", "control finding"),
            ("confirmed without a run on the base", "bug confirmed without a run on the base", "control confirmed without a run on the base"),
            ("a test failed on the change, but the judge refused it", "bug refused by the judge", "control refused by the judge"),
            ("a test gave no clear result", "bug inconclusive", "control inconclusive"),
            ("a gap in what was checked", "bug gap", "control gap"),
            ("a call of the model hit a limit, mostly of turns", "bug limit", "control limit"),
            ("the review failed", "bug error", "control error")):
        print(f"{title}:\n  bug      {rate(cases, bug)}" + (f"\n  control  {rate(cases, control)}" if control else ""))
    table = Counter((found["bug confirmed"], found["control confirmed"]) for _, found in cases)
    print("\nsomething confirmed on: " + ", ".join(
        f"{name} {table[value]}" for name, value in (("only the bug", (True, False)), ("only the control", (False, True)), ("both", (True, True)), ("neither", (False, False)))))
    unread = sum(found["bug unread"] or found["control unread"] for _, found in cases)
    if unread:
        print(f"NOT DONE: {unread} cases have findings that nobody has read, so the rows about the bug and about wrong findings are too low")
    print_missing(args)
    cost = spent([row for row in read(args.out) if args.only in row["repo"]])
    print(f"${cost:.2f} reported, {sum(row.get('seconds', 0) for row in rows) / 60:.0f} minutes of reviews")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("step", choices=("review", "template", "score"))
    parser.add_argument("--out", type=Path, required=True, help="the JSON lines of `review`, in a directory of their own")
    parser.add_argument("--cases", type=Path, default=HERE / "shipped-tests.yaml")
    parser.add_argument("--labels", type=Path, action="append", default=[], help="YAML that `template` wrote, with the verdicts filled in; can be repeated")
    parser.add_argument("--workdir", type=Path, help="clones and caches, can be that of shipped_tests.py")
    parser.add_argument("--hide", type=Path, action="append", default=[], help="another directory that the model must not see, such as a second clone")
    parser.add_argument("--autoreview", default="autoreview")
    parser.add_argument("--claude", default="claude")
    parser.add_argument("--path", default=os.environ["PATH"], help="the PATH that autoreview gets")
    parser.add_argument("--depth", type=int, default=400)
    parser.add_argument("--max-usd", type=float, default=10.0, help="start no case once the reported usage passes this")
    parser.add_argument("--limit", type=int, help="only the first cases of the random order")
    parser.add_argument("--only", default="", help="only repositories with this in their name")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--reference", action="store_true", help="with --probes-only: tests that compare the code with a small second version of it")
    stages = parser.add_mutually_exclusive_group()
    stages.add_argument("--probes-only", action="store_true", help="ask the model only for probes")
    stages.add_argument("--models-only", action="store_true", help="ask the model only for a Qedo model of the changed code")
    stages.add_argument("--fixes", action="store_true", help="review only the bugs, and have them fixed")
    stages.add_argument("--repro-only", action="store_true", help="write tests for the findings, but no probes")
    parser.add_argument("--replay", type=Path, help="directory of another run, whose answers are used again to compare what is done with them: the reviewers', or with --probes-only the tests that the model wrote first, whose cost counts again")
    parser.add_argument("--jobs", type=int, default=1, help="cases at the same time; tests have a time limit, so leave cores free")
    args = parser.parse_args()
    if args.step == "review" and not (args.workdir and shutil.which("bwrap")):
        parser.error("review needs --workdir and bubblewrap (bwrap)")
    if args.replay and args.replay.resolve() == args.out.resolve().parent:
        parser.error("--replay needs another run than --out, whose files are replaced")
    {"review": review_all, "template": template, "score": score}[args.step](args)


if __name__ == "__main__":
    main()
