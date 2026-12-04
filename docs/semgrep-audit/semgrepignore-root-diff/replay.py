"""Replay direct .semgrepignore changes from exact committed merge bases."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import BASE, CASES, ROOT


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DETECTOR = "f3aaca50971b76ea01b8c642a1abfe4b6e5781c8"
CLI_SHA = "716eecc657bb90a7e16704929c4ddd76398541c19b995d003342cd12b491593c"
DEFINITION = "generic/ci/audit/changed-semgrepignore.yaml"
UPSTREAM = "changed-semgrepignore"
RULE = "semgrep-ignore-exclusion-added"


def digest(source):
    return hashlib.sha256(source).hexdigest()


def git(root, *args):
    return subprocess.run(
        ["git", "-C", root, "-c", "maintenance.auto=false", "-c", "gc.auto=0",
         "-c", "core.autocrlf=false", "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        env=dict(os.environ, GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
                 GIT_COMMITTER_DATE="2026-01-01T00:00:00Z"),
        capture_output=True, check=True, timeout=20,
    ).stdout


def commit(root, message):
    git(root, "add", "--all")
    git(root, "commit", "--allow-empty", "-qm", message)
    return git(root, "rev-parse", "HEAD").decode().strip()


def write(root, files):
    for path, source in files.items():
        target = root / path
        if source is None:
            target.unlink()
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source)


def root_entry(root, commit_id):
    entry = git(root, "ls-tree", commit_id, "--", ROOT)
    if not entry:
        return None
    mode, kind, oid, path = entry.decode().split()
    assert (mode, kind, path) == ("100644", "blob", ROOT), entry
    return {"mode": mode, "oid": oid, "sha256": digest(git(root, "show", f"{commit_id}:{ROOT}"))}


def report(cli, output, phase, case, candidate):
    root = output / phase
    root.mkdir()
    git(root, "init", "-q")
    write(root, BASE | case["before"])
    ancestor = commit(root, f"Establish {phase} merge ancestor")
    target = ancestor
    if "target" in case:
        write(root, case["target"])
        target = commit(root, f"Change {phase} target branch")
        git(root, "switch", "--detach", ancestor)
    write(root, case["after"])
    head = commit(root, f"Stage {phase} feature changes")
    base = git(root, "merge-base", target, head).decode().strip()
    assert base == ancestor, (phase, ancestor, target, base)
    before, after = root_entry(root, base), root_entry(root, head)
    if ROOT in case["after"] and case["after"][ROOT] is not None:
        assert after["sha256"] == digest(case["after"][ROOT]), (phase, after)
    if "target" in case:
        assert before != after == root_entry(root, target), (phase, before, after)
    receipt = output / f"{phase}.json"
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", receipt],
        cwd=root, env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache"),
                           AUTOREVIEW_FIXTURE_RULE_IDS=RULE),
        capture_output=True, timeout=45,
    )
    assert receipt.is_file(), run.stderr.decode(errors="replace")
    data = json.loads(receipt.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}, data["target"]
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode(errors="replace"))
    findings = [{"rule": item["source"].get("ruleId"), "path": item["location"]["path"],
                 "line": item["location"]["range"]["startLine"]} for item in data["findings"]]
    exact = sorted((item for item in findings if item["rule"] == RULE),
                   key=lambda item: (item["path"], item["line"]))
    expected = [{"rule": RULE, "path": ROOT, "line": line} for line in case["expected"]] if candidate else []
    assert exact == expected, (phase, exact, expected)
    return {"merge_base": base, "target_tip": target, "head": head,
            "changed_paths": git(root, "diff", "--name-status", base, head).decode().splitlines(),
            "root_at_base": before, "root_at_head": after,
            "analysis_coverage": coverage, "exact_native_hits": exact,
            "other_findings": sorted((item for item in findings if item["rule"] != RULE),
                                     key=lambda item: (item["path"], item["line"], item["rule"] or ""))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--candidate-commit", metavar="SHA")
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    if args.candidate_commit and not re.fullmatch(r"[0-9a-f]{40}", args.candidate_commit):
        parser.error("--candidate-commit requires a full Git commit SHA")
    with args.cli.open("rb") as binary:
        checksum = hashlib.file_digest(binary, "sha256").hexdigest()
    if not args.candidate_commit:
        assert checksum == CLI_SHA, checksum
    yaml = git(args.upstream, "show", f"{PIN}:{DEFINITION}")
    assert re.search(rb"\bid:\s*" + UPSTREAM.encode() + rb"[ \t]*$", yaml, re.MULTILINE)
    assert re.search(rb"^\s*-\s+\.semgrepignore\s*$", yaml, re.MULTILINE)
    paths = git(args.upstream, "ls-tree", "-r", "--name-only", PIN,
                str(Path(DEFINITION).parent)).decode().splitlines()
    assert [path for path in paths if Path(path).name.startswith(UPSTREAM + ".")] == [DEFINITION]
    with tempfile.TemporaryDirectory(prefix="autoreview-semgrepignore-") as directory:
        output = Path(directory)
        result = {"semgrep_pin": PIN, "detector_commit": args.candidate_commit or DETECTOR,
                  "cli_sha256": checksum, "scan_rule_ids": [RULE],
                  "pinned": {"definition": DEFINITION, "sha256": digest(yaml),
                             "upstream_rule_id": UPSTREAM, "companion_fixture": None},
                  "expected_root_lines": {phase: case["expected"] for phase, case in CASES.items()},
                  "runs": {phase: report(args.cli, output, phase, case, bool(args.candidate_commit))
                           for phase, case in CASES.items()}}
    if args.compare:
        assert json.loads(json.dumps(result)) == json.loads(args.compare.read_bytes()), "Receipt changed"
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
