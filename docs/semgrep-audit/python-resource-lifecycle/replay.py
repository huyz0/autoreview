"""Replay stock Python executor-result and socket-close lifecycle evidence."""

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
EXECUTOR = "python-executor-map-result-discarded"
SOCKET = "python-socket-close-skipped-after-shutdown-error"
DEFINITIONS = {
    "uncaught-executor-exceptions": "python/lang/correctness/concurrent",
    "socket-shutdown-close": "python/correctness/socket-shutdown-close",
}
CONTROLS = {
    "controls/executors.py": """from concurrent.futures import ThreadPoolExecutor as Pool
from concurrent.futures.process import ProcessPoolExecutor

def assigned_stock(transform, items):
    pool = Pool(max_workers=2)
    try:
        pool.map(transform, items)
    finally:
        pool.shutdown()

def context_stock(transform, items):
    with Pool(max_workers=2) as pool:
        pool.map(transform, items)

def repeated_context_name(transform, items):
    with Pool(max_workers=2) as pool:
        pool.map(transform, items)
    with Pool(max_workers=2) as pool:
        for result in pool.map(transform, items):
            write_result(result)

def other_stock_pool(transform, items):
    with ProcessPoolExecutor(max_workers=2) as pool:
        pool.map(transform, items)

def all_results_observed(transform, items):
    with Pool(max_workers=2) as pool:
        results = pool.map(transform, items)
        return list(results)

def bounded_consumer(transform, items):
    with Pool(max_workers=2) as pool:
        return next(pool.map(transform, items), None)

def returned_iterator(transform, items):
    return Pool(max_workers=2).map(transform, items)

def assigned_without_reads(transform, items):
    with Pool(max_workers=2) as pool:
        pending = pool.map(transform, items)

def rebound_context_name(transform, items, other):
    with Pool(max_workers=2) as pool:
        pool = other
        pool.map(transform, items)

def private_constructor(transform, items, Pool):
    with Pool(max_workers=2) as pool:
        pool.map(transform, items)
""",
    "controls/sockets.py": """import socket as network
from contextlib import suppress as ignore
from socket import SHUT_RDWR as both

def function_tail(address):
    channel = network.socket(network.AF_INET, network.SOCK_STREAM)
    channel.connect(address)
    try:
        channel.shutdown(both)
        channel.close()
    except OSError:
        pass

def suppresses_shutdown_error(address):
    channel = network.socket(network.AF_INET, network.SOCK_STREAM)
    channel.connect(address)
    with ignore(OSError):
        channel.shutdown(both)
        channel.close()

def factory_produces_owned_socket(address):
    channel = network.create_connection(address)
    try:
        channel.shutdown(both)
        channel.close()
    except OSError:
        pass

def returns_after_ignoring_error(address):
    channel = network.socket(network.AF_INET, network.SOCK_STREAM)
    channel.connect(address)
    try:
        channel.shutdown(both)
        channel.close()
    except OSError:
        pass
    return None

def lexical_socket(address):
    with network.socket(network.AF_INET, network.SOCK_STREAM) as channel:
        channel.connect(address)
        try:
            channel.shutdown(both)
            channel.close()
        except OSError:
            pass

def finally_closes(address):
    channel = network.socket(network.AF_INET, network.SOCK_STREAM)
    channel.connect(address)
    try:
        channel.shutdown(both)
    except OSError:
        pass
    finally:
        channel.close()

def post_handler_close(address):
    channel = network.socket(network.AF_INET, network.SOCK_STREAM)
    channel.connect(address)
    try:
        channel.shutdown(both)
        channel.close()
    except OSError:
        pass
    channel.close()

def unrelated_ignore(address, ignore):
    channel = network.socket(network.AF_INET, network.SOCK_STREAM)
    channel.connect(address)
    with ignore(OSError):
        channel.shutdown(both)
        channel.close()

def unknown_socket(channel):
    try:
        channel.shutdown(both)
        channel.close()
    except OSError:
        pass
""",
    "project_shadow/socket.py": """class socket:
    def shutdown(self, how):
        return None

    def close(self):
        return None
""",
    "project_shadow/job.py": """import socket

def stop():
    channel = socket.socket()
    try:
        channel.shutdown(2)
        channel.close()
    except OSError:
        pass
""",
}


ASSIGNMENT_CONTROLS = {
    "controls/executor_assignment.py": """from concurrent.futures import ThreadPoolExecutor as Pool

def consume_after_context(transform, items):
    with Pool(max_workers=2) as pool:
        results = pool.map(transform, items)
    return list(results)

def reflect_on_assignment(transform, items):
    with Pool(max_workers=2) as pool:
        results = pool.map(transform, items)
    return locals()

def store_on_object(transform, items, owner):
    with Pool(max_workers=2) as pool:
        owner.results = pool.map(transform, items)
""",
}


def environment():
    env = dict(os.environ)
    start = int(env.get("GIT_CONFIG_COUNT", "0"))
    for offset, (key, value) in enumerate((("maintenance.auto", "false"), ("gc.auto", "0"))):
        env[f"GIT_CONFIG_KEY_{start + offset}"] = key
        env[f"GIT_CONFIG_VALUE_{start + offset}"] = value
    env["GIT_CONFIG_COUNT"] = str(start + 2)
    return env


def git(repo, env, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        env=env, capture_output=True, check=True, timeout=15,
    ).stdout


def commit(repo, env, title):
    git(repo, env, "add", "--all")
    git(repo, env, "commit", "-qm", title)
    return git(repo, env, "rev-parse", "HEAD").decode().strip()


def put(repo, path, source, *, check_syntax=True):
    if check_syntax and path.endswith(".py"):
        ast.parse(source, filename=path)
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source)


def stage_pins(repo, upstream, env):
    evidence = {}
    source_hashes = {}
    for rule, stem in DEFINITIONS.items():
        source = git(upstream, env, "show", f"{PIN}:{stem}.py")
        definition = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
        assert re.search(rb"^\s*- id: " + rule.encode() + rb"\s*$", definition, re.M)
        basename = stem.rsplit("/", 1)[-1]
        path = f"pins/{basename}.py"
        put(repo, path, source, check_syntax=rule != "uncaught-executor-exceptions")
        markers = {"ruleid": [], "ok": []}
        for line, text in enumerate(source.decode().splitlines(), 1):
            if match := re.fullmatch(rf"\s*#\s*(ruleid|ok):\s*{rule}\s*", text):
                markers[match[1]].append(line + 1)
        evidence[rule] = {"definition": f"{stem}.yaml", "source": f"{stem}.py",
                          "fixture": path, "markers": markers,
                          "definition_sha256": sha256(definition).hexdigest()}
        if rule == "uncaught-executor-exceptions":
            old = b"print [x for x in executor.map(run_with_app_context, tasks)]"
            assert source.count(old) == 1
            adapted = source.replace(old, b"print([x for x in executor.map(run_with_app_context, tasks)])")
            adapted_path = "adapted/concurrent_python3.py"
        else:
            adapted = b"import socket\n" + source
            adapted_path = "adapted/socket_with_import.py"
        put(repo, adapted_path, adapted)
        source_hashes[path] = sha256(source).hexdigest()
        source_hashes[adapted_path] = sha256(adapted).hexdigest()
    return evidence, source_hashes


def observe(cli, repo, report, env, base, head):
    rules = {EXECUTOR, SOCKET}
    process = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
         "--report-json", report],
        cwd=repo, env=dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(rules)),
                           XDG_CACHE_HOME=str(report.parent / "cache")),
        capture_output=True, timeout=40,
    )
    assert report.is_file(), process.stderr.decode()
    result = json.loads(report.read_bytes())
    assert result["target"]["commits"] == {"base": base, "head": head}
    coverage = result.get("analysisCoverage", [])
    assert process.returncode == 0 and not coverage, (coverage, process.stderr.decode())
    hits = []
    for finding in result["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in rules:
            primary = finding["location"]
            related = sorted([loc["path"], loc["range"]["startLine"]]
                             for loc in finding.get("relatedLocations") or [])
            hits.append([rule, primary["path"], primary["range"]["startLine"], related])
    return sorted(hits), coverage


def candidate_findings(baseline, socket_shadow_fixed, executor_assignment):
    executor_path = "controls/executors.py"
    socket_path = "controls/sockets.py"
    hits = baseline + [
        [EXECUTOR, executor_path, 17, [[executor_path, 1], [executor_path, 16]]],
        [EXECUTOR, "adapted/concurrent_python3.py", 7,
         [["adapted/concurrent_python3.py", 2], ["adapted/concurrent_python3.py", 5]]],
        [SOCKET, socket_path, 18, [[socket_path, 17], [socket_path, 19]]],
        [SOCKET, socket_path, 24, [[socket_path, 22], [socket_path, 25]]],
    ]
    if socket_shadow_fixed:
        hits = [hit for hit in hits if hit[1] != "project_shadow/job.py"]
    if executor_assignment:
        source = CONTROLS[executor_path].splitlines()
        line = next(i for i, text in enumerate(source, 1) if "pending = pool.map" in text)
        hits.append([EXECUTOR, executor_path, line, [[executor_path, 1], [executor_path, line - 1]]])
    return sorted(hits)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda name: Path(name).resolve(strict=True))
    parser.add_argument("upstream", type=lambda name: Path(name).resolve(strict=True))
    parser.add_argument("--expected", type=Path)
    parser.add_argument("--candidate", action="store_true")
    parser.add_argument("--candidate-commit")
    parser.add_argument("--socket-shadow-fixed", action="store_true")
    parser.add_argument("--executor-assignment", action="store_true")
    args = parser.parse_args()
    if args.socket_shadow_fixed and not args.candidate:
        parser.error("--socket-shadow-fixed requires --candidate")
    if args.candidate_commit and not args.candidate:
        parser.error("--candidate-commit requires --candidate")
    if args.executor_assignment and not args.candidate:
        parser.error("--executor-assignment requires --candidate")
    with args.cli.open("rb") as file:
        checksum = file_digest(file, "sha256").hexdigest()
    if not args.candidate:
        assert checksum == ARCHIVE_SHA256, checksum
    env = environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-python-resource-lifecycle-") as folder:
        stage = Path(folder)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", b"Static Python resource-lifecycle fixtures\n")
        base = commit(repo, env, "Prepare resource-lifecycle fixture baseline")
        pins, hashes = stage_pins(repo, args.upstream, env)
        controls = {**CONTROLS, **ASSIGNMENT_CONTROLS} if args.executor_assignment else CONTROLS
        for path, source in controls.items():
            put(repo, path, source.encode())
            hashes[path] = sha256(source.encode()).hexdigest()
        head = commit(repo, env, "Stage pinned and authored resource-lifecycle controls")
        hits, coverage = observe(args.cli, repo, stage / "report.json", env, base, head)
    receipt = {"archive_commit": ARCHIVE, "archive_sha256": checksum, "semgrep_pin": PIN,
               "pins": pins, "source_sha256": dict(sorted(hashes.items())),
               "exact_findings": hits, "analysis_coverage": coverage}
    expected_path = args.expected
    if args.candidate and expected_path is None:
        expected_path = Path(__file__).with_name("baseline.json")
    if expected_path:
        expected = json.loads(expected_path.read_bytes())
        if args.candidate:
            expected["archive_sha256"] = checksum
            expected["exact_findings"] = candidate_findings(
                expected["exact_findings"], args.socket_shadow_fixed, args.executor_assignment
            )
            if args.executor_assignment:
                expected["source_sha256"].update({
                    path: sha256(source.encode()).hexdigest()
                    for path, source in ASSIGNMENT_CONTROLS.items()
                })
        assert receipt == expected, {"expected": expected, "actual": receipt}
    if args.candidate:
        receipt["candidate_sha256"] = receipt.pop("archive_sha256")
        receipt["baseline_archive_commit"] = receipt.pop("archive_commit")
        receipt["socket_shadow_fixed"] = args.socket_shadow_fixed
        if args.executor_assignment:
            receipt["executor_assignment"] = True
        if args.candidate_commit:
            receipt["candidate_commit"] = args.candidate_commit
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
