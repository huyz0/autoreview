"""Replay the fixed shared /tmp path detector without executing fixture code."""

import argparse
import ast
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
UPSTREAM = "python/lang/best-practice/hardcoded-tmp-path"
RULE = "python-predictable-shared-temp-file"
PINNED = "pinned/hardcoded-tmp-path.py"
AUTHORED = "controls/shared_tmp.py"
BOUNDARY = "controls/boundary.py"

CONTROLS = '''from io import open as open_io
from pathlib import Path
from tempfile import TemporaryDirectory, mkdtemp

MODE = "ab"

def append_status(data):
    with open_io(
        "/tmp/tool-status.bin",
        MODE,
    ) as handle:  # stock alias, fixed path and stable creating mode
        handle.write(data)

def output_bytes(data):
    path = Path("/tmp") / "tool-report.bin"
    return path.write_bytes(data)

def output_text(data):
    return Path("/tmp/tool-report.txt").write_text(data, encoding="utf-8")

def path_open(data):
    with Path("/tmp/tool-report.txt").open("wb") as handle:
        handle.write(data)

def public_read():
    with open("/tmp/public-status.txt", "r", encoding="utf-8") as handle:
        return handle.read()

def public_handoff(data):
    with open("/tmp/public-status.txt", "xb") as handle:
        handle.write(data)

def atomic_owned_dir(data):
    with TemporaryDirectory() as root:
        return (Path(root) / "tool-report.bin").write_bytes(data)

def explicit_owned_dir(data):
    root = mkdtemp(dir="/tmp")
    return (Path(root) / "tool-report.bin").write_bytes(data)

def nested_existing(root, data):
    Path("/tmp/app-private").mkdir(mode=0o700, exist_ok=True)
    (Path("/tmp/app-private") / "tool-report.bin").write_bytes(data)
    (Path(root) / "tool-report.bin").write_bytes(data)

def other_roots(data):
    Path("/tmpfiles/tool-report.bin").write_bytes(data)
    Path("./tmp/tool-report.bin").write_bytes(data)
    Path("/srv/private/tool-report.bin").write_bytes(data)
    Path("/tmp").write_bytes(data)

def this_is_not_our_open(open, opener):
    open("/tmp/tool-report.bin", "wb")

def custom_io(opener, options, mode):
    open("/tmp/tool-report.bin", "wb", opener=opener)
    open("/tmp/tool-report.bin", **options)
    open("/tmp/tool-report.bin", mode)
    open("/tmp/tool-report.bin", "r+")
    open("/tmp/tool-report.bin", "wb", closefd=False)

def other_path(Path, data):
    Path("/tmp/tool-report.bin").write_bytes(data)
'''
BEFORE = '''DESTINATION = "/srv/private/boundary.bin"
MODE = "rb"

def write_at_destination():
    with open(DESTINATION, "wb") as handle:
        handle.write(b"status")

def write_in_mode():
    with open("/tmp/mode-boundary.bin", MODE) as handle:
        handle.write(b"status")
'''
AFTER = BEFORE.replace("/srv/private/boundary.bin", "/tmp/boundary.bin").replace('"rb"', '"ab"')
EXPECTED = {PINNED: [3], AUTHORED: [8, 16, 19, 22]}
RELATED = {(AUTHORED, 8): {1, 5, 9, 10}, (AUTHORED, 16): {2, 15}}


def git(root, *args):
    return subprocess.run(
        ["git", "-C", root, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        capture_output=True, check=True, timeout=10,
    ).stdout


def write(root, path, data):
    dest = root / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    raw = data.encode() if isinstance(data, str) else data
    ast.parse(raw, filename=path)
    dest.write_bytes(raw)


def commit(root, message):
    git(root, "add", "--all")
    git(root, "commit", "-qm", message)
    return git(root, "rev-parse", "HEAD").decode().strip()


def review(cli, root, receipt, base, head, changed=False):
    command = [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
               "--static-only", "--report-json", receipt]
    if changed:
        command.append("--changed-lines")
    env = dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=RULE, XDG_CACHE_HOME=str(receipt.parent / "cache"))
    run = subprocess.run(command, cwd=root, env=env, capture_output=True, timeout=40)
    assert receipt.is_file(), (run.returncode, run.stderr.decode())
    report = json.loads(receipt.read_bytes())
    coverage = report.get("analysisCoverage", [])
    observed_skips = {(entry.get("rule"), entry.get("reason"), entry.get("path"), entry.get("line"))
                      for entry in coverage}
    expected_skip = ("python-flask-request-to-open-path", "unsupported_python_flow", AUTHORED, 57)
    assert observed_skips <= {expected_skip}, coverage
    assert run.returncode == 0 or (run.returncode == 1 and observed_skips == {expected_skip}), run.stderr.decode()
    assert report["target"]["commits"] == {"head": head, "base": base}
    rows = [{
        "path": item["location"]["path"],
        "line": item["location"]["range"]["startLine"],
        "related": sorted((loc["path"], loc["range"]["startLine"])
                          for loc in item.get("relatedLocations") or []),
    } for item in report["findings"] if item["source"].get("ruleId") == RULE]
    return rows, coverage


def verify(rows, claims, related):
    actual = {}
    for row in rows:
        path, line = row["path"], row["line"]
        actual.setdefault(path, []).append(line)
        required = related.get((path, line), set())
        assert required <= {index for where, index in row["related"] if where == path}, row
    assert {path: sorted(lines) for path, lines in actual.items()} == claims, rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--baseline", action="store_true", help="Expect no hits from older CLI")
    parser.add_argument("--detector-commit")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="autoreview-shared-temp-replay-") as folder:
        stage = Path(folder)
        root = stage / "repo"
        root.mkdir()
        git(root, "init", "-q")
        pinned = git(args.upstream, "show", f"{PIN}:{UPSTREAM}.py")
        definition = git(args.upstream, "show", f"{PIN}:{UPSTREAM}.yaml")
        (root / "README.md").write_text("Source-only static fixture replay\n")
        base = commit(root, "Fixture baseline")
        write(root, PINNED, pinned)
        write(root, AUTHORED, CONTROLS)
        head = commit(root, "Exact pinned fixture and ownership controls")
        full, full_skips = review(args.cli, root, stage / "full.json", base, head)
        verify(full, {} if args.baseline else EXPECTED, RELATED)

        write(root, BOUNDARY, BEFORE)
        before = commit(root, "Existing operations before path and mode edits")
        write(root, BOUNDARY, AFTER)
        after = commit(root, "Change only pathname and creating mode origins")
        changed, changed_skips = review(args.cli, root, stage / "changed.json", before, after, changed=True)
        verify(changed, {} if args.baseline else {BOUNDARY: [5, 9]},
               {(BOUNDARY, 5): {1}, (BOUNDARY, 9): {2}})
        print(json.dumps({
            "detector_commit": args.detector_commit, "cli_sha256": sha256(args.cli.read_bytes()).hexdigest(),
            "rule": RULE, "pin": PIN, "definition_sha256": sha256(definition).hexdigest(),
            "pinned_source_sha256": sha256(pinned).hexdigest(),
            "fixture_base": base, "fixture_head": head, "changed_base": before, "changed_head": after,
            "full": full, "full_skips": full_skips, "changed_lines": changed, "changed_skips": changed_skips,
        }, indent=2))


if __name__ == "__main__":
    main()
