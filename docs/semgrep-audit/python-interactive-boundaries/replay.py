"""Static replay for stock debugger and interactive exit entry points."""

import argparse
import ast
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ARCHIVE = "734771a886cc141dc84ccac5d4f0ee25d8a58fad"
ARCHIVE_SHA256 = "20d66ef59d95c131200976986149938207db5389d39d69b4114673f6fde78552"
DEBUGGER = "python-debugger-entrypoint"
EXIT = "python-interactive-exit-in-program"
DEFINITIONS = {
    "use-sys-exit": "python/lang/correctness/exit",
    "pdb-remove": "python/lang/correctness/pdb",
    "python-debugger-found": "python/lang/best-practice/pdb",
}
CONTROLS = {
    "controls/exits.py": """import builtins
import sys
from sys import exit as terminate

def legacy_command():
    exit(2)

def legacy_utility():
    builtins.quit()

def normal_command():
    sys.exit(2)

def aliased_normal():
    terminate(2)

def external_exit(exit):
    exit(2)

def existing_local_exit():
    exit = sys.exit
    exit(2)

def unreachable_function_import():
    if False:
        from sys import exit
    exit(2)
""",
    "controls/unreachable_module_import.py": """import sys

if False:
    from sys import exit

def legacy_command():
    exit(2)

if True:
    exit(3)
""",
    "controls/conditional_module_import.py": """import sys
from .settings import use_standard_exit

if use_standard_exit:
    from sys import exit

def deferred():
    exit(2)
""",
    "controls/debugging.py": """import pdb as debug
from pdb import Pdb as Debugger
from pdb import set_trace as trace

def module_entry():
    debug.set_trace()

def imported_entry():
    trace()

def inline_instance_entry():
    Debugger().set_trace()

def local_instance_entry():
    session = Debugger()
    session.set_trace()

def aliased_instance_entry():
    session = debug.Pdb()
    selected = session
    selected.set_trace()

def unbound_instance_method():
    debug.Pdb.set_trace()

def unbound_method_with_instance():
    debug.Pdb.set_trace(Debugger())

def import_or_construct_only():
    return Debugger()

def unrelated_receiver(session):
    session.set_trace()

def impossible_local_before_assignment():
    debug.set_trace()
    debug = "local name determined by compiler"

def member_replaced(handler):
    session = Debugger()
    session.set_trace = handler
    session.set_trace()

if False:
    debug.set_trace()
""",
    "controls/guarded_probe.py": """import pdb

def diagnostics(settings):
    if settings.interactive_debug:
        pdb.set_trace()

if False:
    exit(2)
    pdb.set_trace()
""",
    "controls/import_only.py": """import pdb

HELP = pdb.__doc__
""",
    "shadow/pdb.py": """def set_trace():
    return None
""",
    "shadow/worker.py": """import pdb

def run():
    pdb.set_trace()
""",
}
PDB_EDGES_PATH = "controls/pdb_instance_edges.py"
PDB_EDGES = """from pdb import Pdb as Debugger

def through_method_alias():
    pause = Debugger.set_trace
    pause(Debugger())

def through_class_alias():
    Factory = Debugger
    debugger = Factory()
    debugger.set_trace()

def explicit_keyword_instance():
    Debugger.set_trace(self=Debugger())

def instance_passed_to_opaque_code(configure):
    debugger = Debugger()
    configure(debugger)
    debugger.set_trace()

def alias_passed_to_opaque_code(configure):
    debugger = Debugger()
    selected = debugger
    configure(selected)
    selected.set_trace()

def dynamic_method_owner(Factory):
    pause = Factory.set_trace
    pause(Factory())

def unrelated_explicit_instance(instance):
    Debugger.set_trace(instance)

def unbound_without_receiver():
    pause = Debugger.set_trace
    pause()

def escaped_class_alias(configure):
    Factory = Debugger
    configure(Factory)
    Factory().set_trace()

def escaped_method_alias(configure):
    pause = Debugger.set_trace
    configure(pause)
    pause(Debugger())
"""


def git(repo, env, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "maintenance.auto=false", "-c", "gc.auto=0",
         "-c", "user.name=Fixture Replay", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        env=env, capture_output=True, check=True, timeout=15,
    ).stdout


def put(repo, path, source):
    if path.endswith(".py"):
        ast.parse(source, filename=path)
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source)


def commit(repo, env, title):
    git(repo, env, "add", "--all")
    git(repo, env, "commit", "-qm", title)
    return git(repo, env, "rev-parse", "HEAD").decode().strip()


def stage(repo, env, upstream):
    rows = {}
    hashes = {}
    for rule, stem in DEFINITIONS.items():
        definition = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, env, "show", f"{PIN}:{stem}.py")
        assert re.search(rb"^\s*- id: " + rule.encode() + rb"\s*$", definition, re.M)
        path = f"pins/{rule}/{stem.rsplit('/', 1)[-1]}.py"
        put(repo, path, source)
        hashes[path] = sha256(source).hexdigest()
        if stem.endswith("/pdb"):
            neutral_path = f"renamed/{rule}.py"
            put(repo, neutral_path, source)
            hashes[neutral_path] = hashes[path]
        markers = {"ruleid": [], "ok": []}
        for line, text in enumerate(source.decode().splitlines(), 1):
            if match := re.fullmatch(rf"\s*#\s*(ruleid|ok):\s*{rule}\s*", text):
                markers[match[1]].append(line + 1)
        rows[rule] = {"definition": f"{stem}.yaml", "source": f"{stem}.py",
                      "fixture": path, "markers": markers,
                      "definition_sha256": sha256(definition).hexdigest()}
    for path, source in CONTROLS.items():
        put(repo, path, source.encode())
        hashes[path] = sha256(source.encode()).hexdigest()
    return rows, dict(sorted(hashes.items()))


def observe(cli, repo, report, env, base, head):
    rules = {DEBUGGER, EXIT}
    child_env = dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(rules)),
                     XDG_CACHE_HOME=str(report.parent / "cache"))
    process = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
         "--report-json", report],
        cwd=repo, env=child_env, capture_output=True, timeout=40,
    )
    assert report.is_file(), process.stderr.decode()
    result = json.loads(report.read_bytes())
    assert result["target"]["commits"] == {"base": base, "head": head}
    coverage = result.get("analysisCoverage", [])
    assert process.returncode == 0 and not coverage, (coverage, process.stderr.decode())
    hits = []
    for finding in result["findings"]:
        rule = finding["source"].get("ruleId")
        if rule not in rules:
            continue
        primary = finding["location"]
        related = sorted([loc["path"], loc["range"]["startLine"]]
                         for loc in finding.get("relatedLocations") or [])
        hits.append([rule, primary["path"], primary["range"]["startLine"], related])
    return sorted(hits), coverage


def candidate_pdb_findings(baseline):
    path = "controls/debugging.py"
    hits = []
    for hit in baseline:
        if hit[:3] == [DEBUGGER, path, 24]:
            continue
        if hit[:3] == [DEBUGGER, path, 27]:
            hit = [*hit[:3], [[path, 1], [path, 2]]]
        hits.append(hit)
    return sorted(hits + [
        [DEBUGGER, path, 16, [[path, 2], [path, 15]]],
        [DEBUGGER, path, 21, [[path, 1], [path, 19], [path, 20]]],
        [DEBUGGER, PDB_EDGES_PATH, 5, [[PDB_EDGES_PATH, 1]]],
        [DEBUGGER, PDB_EDGES_PATH, 10, [[PDB_EDGES_PATH, 1], [PDB_EDGES_PATH, 9]]],
        [DEBUGGER, PDB_EDGES_PATH, 13, [[PDB_EDGES_PATH, 1]]],
    ])


BRANCH_PATH = "controls/literal_branches.py"
BRANCHES = """import pdb
from .settings import should_pause

if not None:
    pass
elif should_pause:
    pdb.set_trace()
else:
    exit(1)

if should_pause:
    pass
elif not False:
    pdb.set_trace()
else:
    pdb.set_trace()

while False:
    exit(1)
"""


def candidate_reachability_findings(hits):
    unreachable = {("controls/debugging.py", 45), ("controls/guarded_probe.py", 8),
                   ("controls/guarded_probe.py", 9)}
    hits = [hit for hit in hits if (hit[1], hit[2]) not in unreachable]
    return sorted(hits + [
        [EXIT, "pins/use-sys-exit/exit.py", 9, []],
        [EXIT, "pins/use-sys-exit/exit.py", 14, []],
        [EXIT, "controls/unreachable_module_import.py", 7, []],
        [EXIT, "controls/unreachable_module_import.py", 10, []],
        [DEBUGGER, BRANCH_PATH, 14, [[BRANCH_PATH, 1]]],
    ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda name: Path(name).resolve(strict=True))
    parser.add_argument("upstream", type=lambda name: Path(name).resolve(strict=True))
    parser.add_argument("--expected", type=Path)
    parser.add_argument("--candidate-pdb-instance", action="store_true")
    parser.add_argument("--candidate-reachability", action="store_true")
    parser.add_argument("--candidate-commit")
    args = parser.parse_args()
    candidate = args.candidate_pdb_instance or args.candidate_reachability
    if args.candidate_commit and not candidate:
        parser.error("--candidate-commit requires a candidate replay mode")
    with args.cli.open("rb") as file:
        checksum = file_digest(file, "sha256").hexdigest()
    if not candidate:
        assert checksum == ARCHIVE_SHA256, checksum
    env = dict(os.environ, GIT_CONFIG_COUNT="2",
               GIT_CONFIG_KEY_0="maintenance.auto", GIT_CONFIG_VALUE_0="false",
               GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    with tempfile.TemporaryDirectory(prefix="autoreview-python-interactive-") as folder:
        stage_dir = Path(folder)
        repo = stage_dir / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", b"Static interactive-boundary fixtures\n")
        base = commit(repo, env, "Prepare interactive-boundary fixture baseline")
        pins, hashes = stage(repo, env, args.upstream)
        if args.candidate_pdb_instance:
            put(repo, PDB_EDGES_PATH, PDB_EDGES.encode())
            hashes[PDB_EDGES_PATH] = sha256(PDB_EDGES.encode()).hexdigest()
        if args.candidate_reachability:
            put(repo, BRANCH_PATH, BRANCHES.encode())
            hashes[BRANCH_PATH] = sha256(BRANCHES.encode()).hexdigest()
        head = commit(repo, env, "Stage pinned and authored controls")
        hits, coverage = observe(args.cli, repo, stage_dir / "report.json", env, base, head)
    receipt = {"archive_commit": ARCHIVE, "archive_sha256": checksum, "semgrep_pin": PIN,
               "pins": pins, "source_sha256": hashes, "exact_findings": hits,
               "analysis_coverage": coverage}
    expected_path = args.expected
    if candidate and expected_path is None:
        expected_path = Path(__file__).with_name("baseline.json")
    if expected_path:
        expected = json.loads(expected_path.read_bytes())
        if candidate:
            expected["archive_sha256"] = checksum
        if args.candidate_pdb_instance:
            expected["source_sha256"][PDB_EDGES_PATH] = sha256(PDB_EDGES.encode()).hexdigest()
            expected["exact_findings"] = candidate_pdb_findings(expected["exact_findings"])
        if args.candidate_reachability:
            expected["source_sha256"][BRANCH_PATH] = sha256(BRANCHES.encode()).hexdigest()
            expected["exact_findings"] = candidate_reachability_findings(expected["exact_findings"])
        assert receipt == expected, {"expected": expected, "actual": receipt}
    if candidate:
        receipt["candidate_sha256"] = receipt.pop("archive_sha256")
        receipt["baseline_archive_commit"] = receipt.pop("archive_commit")
        if args.candidate_commit:
            receipt["candidate_commit"] = args.candidate_commit
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
