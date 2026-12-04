"""Replay exact hashability and typed key equality findings without executing fixture code."""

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
DETECTOR = "862a464606e63e1b7afa9a7653d0f2882ae0f430"
ARCHIVE_HASH = "e9fc3d9399442e7ac5910b8e27ffe082352e01f57761c13e50a82983fc90f40a"
HASH = "python-hashes-unhashable-equality-class"
DICT = "python-duplicate-literal-dict-key"
SET = "python-duplicate-literal-set-element"
RULES = {HASH, DICT, SET}
PINS = {
    "missing-hash-with-eq": "python/lang/best-practice/missing-hash-with-eq",
    "useless-literal": "python/lang/maintainability/useless-literal",
    "useless-literal-set": "python/lang/maintainability/useless-literal-set",
}
HASHABILITY = """import builtins

class Token:
    def __eq__(self, other):
        return isinstance(other, Token)

class Key:
    def __eq__(self, other):
        return isinstance(other, Key)

    def __hash__(self):
        return 0

class ExplicitlyUnhashable:
    __hash__ = None

    def __eq__(self, other):
        return isinstance(other, ExplicitlyUnhashable)

class FactoryLike:
    def __new__(cls):
        return "stable reference"

    def __eq__(self, other):
        return isinstance(other, FactoryLike)

class InheritedHash(Key):
    __hash__ = Key.__hash__

    def __eq__(self, other):
        return isinstance(other, InheritedHash)

def slots():
    item = Token()
    alias = item
    direct = builtins.hash(item)
    simple_set = {item}
    indirect_key = {alias: "status"}
    tuple_key = {(alias, "stable"): "status"}
    return direct, simple_set, indirect_key, tuple_key

def builtins_and_methods():
    item = Token()
    inserted = set([item])
    constructed = dict([(item, "status")])
    frozen = frozenset([item])
    cache = set()
    cache.add(item)
    registry = {}
    registry[item] = "status"
    return inserted, constructed, frozen, cache, registry

def clean(unknown, external_set):
    item = Token()
    keep_in_values = {"status": item}
    keep_in_list = [item]
    compare_only = item in [Token()]
    stock_hashable = {Key(): "cached"}
    factory_like = {FactoryLike()}
    inherited = {InheritedHash()}
    deliberate_no_hash = ExplicitlyUnhashable()
    external_set.add(item)
    unresolved = {unknown}
    return keep_in_values, keep_in_list, compare_only, stock_hashable, factory_like, inherited, deliberate_no_hash, unresolved

def shadowed(set, dict, hash):
    item = Token()
    return set([item]), dict([(item, "status")]), hash(item)

def explicit_none_consumed():
    item = ExplicitlyUnhashable()
    return {item}

class Reconfigured:
    def __eq__(self, other):
        return isinstance(other, Reconfigured)

RuntimeAlias = Reconfigured
RuntimeAlias.__hash__ = lambda self: 0

def reconfigured():
    return {Reconfigured()}
"""
KEYS = """import builtins

def configuration():
    numeric_aliases = {
        1: "default",
        True: "replacement",
        1.0: "final",
    }
    tuple_aliases = {
        (0, "group"): "default",
        (-0.0, "group"): "replacement",
    }
    different_types = {1: "active", "1": "display", b"1": "wire"}
    equal_bytes = {b"mail": "base", b"mail": "replacement"}
    mixed_set = {1, True, 1.0}
    fixed_tuple_set = {(1, "primary"), (1, "secondary")}
    valid_dict = builtins.dict([(1, "default"), (True, "replacement")])
    valid_set = builtins.set([(1, "primary"), (1.0, "primary")])
    valid_frozen = frozenset([1, True])
    first_key = (1, "tag")
    second_key = (True, "tag")
    hidden_key = {first_key: "a", second_key: "b"}
    return numeric_aliases, tuple_aliases, different_types, equal_bytes, mixed_set, fixed_tuple_set, valid_dict, valid_set, valid_frozen, hidden_key

def shadowed(dict, set):
    return dict([(1, "a"), (1, "a")]), set([(1, "a"), (1, "a")])
"""
BEFORE = """class Hashable:
    def __eq__(self, other):
        return isinstance(other, Hashable)

    def __hash__(self):
        return 0

class Token:
    def __eq__(self, other):
        return isinstance(other, Token)

def compute():
    target = Hashable()
    return hash(target)
"""
AFTER = BEFORE.replace("target = Hashable()", "target = Token()")
STAGED = {"controls/hashability.py": HASHABILITY, "controls/keys.py": KEYS}
BOUNDARY = "controls/changed_origin.py"


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
         "-c", "maintenance.auto=false", "-c", "gc.auto=0", *args],
        capture_output=True, check=True, timeout=15,
    ).stdout


def put(repo, path, content):
    dest = repo / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    data = content.encode() if isinstance(content, str) else content
    if path.endswith(".py"):
        ast.parse(data, filename=path)
    dest.write_bytes(data)


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def load_pins(repo, upstream):
    evidence = {}
    for rule, stem in PINS.items():
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, "show", f"{PIN}:{stem}.py")
        assert re.findall(rb"^\s*- id: (.+)$", definition, re.MULTILINE) == [rule.encode()]
        path = f"pins/{rule}.py"
        put(repo, path, source)
        markers = {"ruleid": [], "ok": []}
        for line, text in enumerate(source.decode().splitlines(), 1):
            if match := re.fullmatch(rf"\s*#\s*(ruleid|ok):\s*{rule}\s*", text):
                markers[match[1]].append(line + 1)
        evidence[rule] = {"path": path, "definition": f"{stem}.yaml",
                          "source": f"{stem}.py", "definition_sha256": sha256(definition).hexdigest(),
                          "source_sha256": sha256(source).hexdigest(), "markers": markers}
    return evidence


def observe(cli, repo, report, base, head, changed=False):
    env = dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(RULES)),
               XDG_CACHE_HOME=str(report.parent / "cache"))
    command = [cli, "diff", "--static-only", "--base", base, "--head", head,
               "--expected-head", head, "--report-json", report]
    if changed:
        command.append("--changed-lines")
    result = subprocess.run(command, cwd=repo, env=env, capture_output=True, timeout=55)
    assert report.is_file(), result.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"] == {"head": head, "base": base}
    coverage = data.get("analysisCoverage", [])
    assert result.returncode == 0 and not coverage, (coverage, result.stderr.decode())
    rows = []
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule not in RULES:
            continue
        loc = finding["location"]
        related = sorted([item["path"], item["range"]["startLine"]]
                         for item in finding.get("relatedLocations") or [])
        rows.append([rule, loc["path"], loc["range"]["startLine"], related])
    return {"base": base, "head": head, "exact_findings": sorted(rows), "analysis_coverage": coverage}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--compare-baseline", type=Path)
    parser.add_argument("--candidate-sha")
    args = parser.parse_args()
    assert git(args.upstream, "rev-parse", "HEAD").decode().strip() == PIN
    with args.cli.open("rb") as image:
        digest = file_digest(image, "sha256").hexdigest()
    if not args.candidate_sha:
        assert digest == ARCHIVE_HASH, digest
    with tempfile.TemporaryDirectory(prefix="autoreview-python-hashability-") as directory:
        stage = Path(directory)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        put(repo, "README.md", "Static Python correctness fixture matrix\n")
        empty = commit(repo, "Empty baseline")
        pins = load_pins(repo, args.upstream)
        for path, source in STAGED.items():
            put(repo, path, source)
        head = commit(repo, "Exact pinned definitions and ownership controls")
        scans = {"full": observe(args.cli, repo, stage / "full.json", empty, head)}
        put(repo, BOUNDARY, BEFORE)
        before = commit(repo, "Resolve hashable initial argument")
        put(repo, BOUNDARY, AFTER)
        after = commit(repo, "Change only the resolved constructor")
        scans["boundary_whole_file"] = observe(args.cli, repo, stage / "whole.json", before, after)
        scans["boundary_changed_lines"] = observe(args.cli, repo, stage / "changed.json", before, after, True)
    result = {"detector_commit": args.candidate_sha or DETECTOR, "archive_sha256": digest, "semgrep_pin": PIN,
              "pins": pins, "authored_sources": {p: sha256(s.encode()).hexdigest() for p, s in STAGED.items()},
              "scans": scans}
    if args.compare_baseline:
        expected = json.loads(args.compare_baseline.read_bytes())
        assert {k: v for k, v in result.items() if k != "scans"} == {
            k: v for k, v in expected.items() if k != "scans"}
        for name, scan in scans.items():
            for key in ("exact_findings", "analysis_coverage"):
                assert scan[key] == expected["scans"][name][key], (name, key, scan[key])
    if args.candidate_sha:
        baseline = json.loads(Path(__file__).with_name("baseline.json").read_bytes())
        actual = scans["full"]["exact_findings"]
        assert [row for row in actual if row[0] != HASH] == [
            row for row in baseline["scans"]["full"]["exact_findings"] if row[0] != HASH
        ], actual
        path = "controls/hashability.py"
        expected = [
            [HASH, path, line, [[path, related] for related in provenance]]
            for line, provenance in (
                (36, [4, 34]), (37, [4, 34]), (38, [4, 34, 35]),
                (39, [4, 34, 35]), (44, [4, 43]), (45, [4, 43]), (46, [4, 43]),
                (72, [15, 17, 71]),
            )
        ]
        assert [row for row in actual if row[0] == HASH] == expected, actual
        changed = [[HASH, BOUNDARY, 14, [[BOUNDARY, 9], [BOUNDARY, 13]]]]
        for name in ("boundary_whole_file", "boundary_changed_lines"):
            assert scans[name]["exact_findings"] == changed, (name, scans[name])
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
