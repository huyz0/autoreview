"""Replay three Go Semgrep files and native branch, equality and path controls."""

import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import AUTHORED, BASE, BRANCHES, EQUALITY, PATHS, PATH_ALIAS


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DETECTOR = "aa5562c4d3af099f89951b751400adec3de25458"
CLI_SHA = "430e5410101baf398d95f1a687b26afe70866d105f02886192418d7de0be4cc9"
SELF = "go-no-self-comparison"
LITERAL = "go-literal-boolean-condition"
BRANCH = "go-identical-if-branches"
REPEATED = "go-redundant-else-if-condition"
FILESYSTEM = "go-filesystem-path-join-windows-semantics"
IDS = (SELF, LITERAL, BRANCH, REPEATED, FILESYSTEM)
PINS = {
    "go/lang/correctness/useless-eqeq": (
        ("eqeq-is-bad", SELF, [8], [10], [8, 10]),
        ("hardcoded-eq-true-or-false", LITERAL, [13], [], [13]),
    ),
    "go/lang/maintainability/useless-ifelse": (
        ("useless-if-conditional", REPEATED, [14], [], [16]),
        ("useless-if-body", BRANCH, [21], [], [24]),
    ),
    "go/lang/correctness/use-filepath-join": (
        ("use-filepath-join", FILESYSTEM, [17, 32], [12, 14, 27, 35, 38], []),
    ),
}
ARCHIVED = {
    BRANCHES: {REPEATED: [6], BRANCH: [43], LITERAL: [68]},
    EQUALITY: {SELF: [6, 22, 26, 30, 34]},
    PATHS: {FILESYSTEM: [13]},
}
IMPROVEMENTS = {
    "outer-initializer": ((BRANCHES, REPEATED, 15),),
    "windows-early-return": ((PATHS, FILESYSTEM, 22), (PATH_ALIAS, FILESYSTEM, 15)),
}


def digest(source):
    return hashlib.sha256(source.encode() if isinstance(source, str) else source).hexdigest()


def git(root, *args):
    return subprocess.run(
        ["git", "-C", root, "-c", "maintenance.auto=false", "-c", "gc.auto=0",
         "-c", "user.name=Fixture Replay", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args],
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
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.encode() if isinstance(source, str) else source)


def report(cli, output, phase, before, after, expected):
    root = output / phase
    root.mkdir()
    git(root, "init", "-q")
    write(root, before)
    base = commit(root, f"Establish {phase} Go deterministic control baseline")
    write(root, after)
    head = commit(root, f"Stage {phase} Go controls")
    receipt = output / f"{phase}.json"
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--aspects", "correctness,maintainability", "--report-json", receipt],
        cwd=root, env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache"),
                           AUTOREVIEW_FIXTURE_RULE_IDS=",".join(IDS),
                           GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local"),
        capture_output=True, timeout=45,
    )
    assert receipt.is_file(), run.stderr.decode(errors="replace")
    data = json.loads(receipt.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}, data["target"]
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode(errors="replace"))
    exact, other, native_evidence = {}, [], []
    for item in data["findings"]:
        rule = item["source"].get("ruleId")
        location = item["location"]
        path, line = location["path"], location["range"]["startLine"]
        record = {"rule": rule, "path": path, "line": line}
        if rule in IDS:
            exact.setdefault(path, {}).setdefault(rule, []).append(line)
            record["related"] = [{"path": evidence["path"], "line": evidence["range"]["startLine"]}
                                 for evidence in item.get("relatedLocations", [])]
            native_evidence.append(record)
        else:
            other.append(record)
    for rules in exact.values():
        for lines in rules.values():
            lines.sort()
    assert exact == expected, (phase, exact, expected)
    return {"base": base, "head": head, "analysis_coverage": coverage, "exact_native_hits": exact,
            "native_evidence": sorted(native_evidence, key=lambda item: (item["path"], item["line"], item["rule"])),
            "other_findings": sorted(other, key=lambda item: (item["path"], item["line"], item["rule"] or ""))}


def marks(raw, marker, rule):
    expression = re.compile(rb"^\s*//\s*" + marker + rb":\s*" + rule.encode() + rb"\s*$")
    return [index + 2 for index, line in enumerate(raw.splitlines()) if expression.search(line)]


def pinned(upstream):
    raw_files, metadata, expected = {}, {}, {}
    for stem, definitions in PINS.items():
        definition, fixture = stem + ".yaml", stem + ".go"
        yaml = git(upstream, "show", f"{PIN}:{definition}")
        raw = git(upstream, "show", f"{PIN}:{fixture}")
        path = "pins/" + fixture
        raw_files[path] = raw
        mappings = {}
        for rule, native, positive, clean, hits in definitions:
            assert re.search(rb"\bid:\s*" + rule.encode() + rb"[ \t]*$", yaml, re.MULTILINE)
            assert marks(raw, b"ruleid", rule) == positive, (rule, positive)
            assert marks(raw, b"ok", rule) == clean, (rule, clean)
            mappings[rule] = {"native_rule_id": native, "positive_lines": positive, "clean_lines": clean}
            if hits:
                expected.setdefault(path, {})[native] = hits
        metadata[stem] = {"definition": definition, "definition_sha256": digest(yaml), "fixture": fixture,
                          "raw_sha256": digest(raw), "path": path, "mappings": mappings}
    return raw_files, metadata, expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--candidate-commit", metavar="SHA")
    parser.add_argument("--improvement", action="append", choices=IMPROVEMENTS, default=[])
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    if args.candidate_commit and not re.fullmatch(r"[0-9a-f]{40}", args.candidate_commit):
        parser.error("--candidate-commit requires a full Git commit SHA")
    if args.improvement and not args.candidate_commit:
        parser.error("--improvement requires --candidate-commit")
    with args.cli.open("rb") as binary:
        checksum = hashlib.file_digest(binary, "sha256").hexdigest()
    if not args.candidate_commit:
        assert checksum == CLI_SHA, checksum
    raw, pins, pinned_expected = pinned(args.upstream)
    authored = {path: {"sha256": digest(source),
                       "anchors": [{"line": number, "contract": line.partition("control: ")[2]}
                                   for number, line in enumerate(source.splitlines(), 1) if "control: " in line]}
                for path, source in AUTHORED.items()}
    expected = deepcopy(ARCHIVED)
    changes = sorted(set(args.improvement))
    for improvements in IMPROVEMENTS.values():
        for path, _, line in improvements:
            assert line in {item["line"] for item in authored[path]["anchors"]}
    for name in changes:
        for path, rule, line in IMPROVEMENTS[name]:
            lines = expected.setdefault(path, {}).setdefault(rule, [])
            lines.append(line)
            lines.sort()
    with tempfile.TemporaryDirectory(prefix="autoreview-go-deterministic-") as directory:
        output = Path(directory)
        result = {"semgrep_pin": PIN, "detector_commit": args.candidate_commit or DETECTOR,
                  "cli_sha256": checksum, "scan_rule_ids": IDS, "pins": pins,
                  "authored": authored, "improvements": changes,
                  "expected_bounded_improvements": IMPROVEMENTS,
                  "runs": {"raw": report(args.cli, output, "raw", {}, raw, pinned_expected),
                           "authored": report(args.cli, output, "authored", BASE, AUTHORED, expected)}}
    if args.compare:
        assert json.loads(json.dumps(result)) == json.loads(args.compare.read_bytes()), "Receipt changed"
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
