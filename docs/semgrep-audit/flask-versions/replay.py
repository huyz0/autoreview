"""Replay release-declared Flask legacy API and JSON parsing controls."""

import argparse
import ast
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import PROBES, PROFILES


CHECKPOINT = "5499f7c79e4be074144b8e606739da0668d94b33"
CLI_SHA256 = "c2143417497e9b32deae8d9923a6978a56db4a0af2082e74580c9a48f53cc568"
LEGACY = "python-flask-legacy-api-for-declared-version"
JSON_MEDIA = "python-flask-strict-json-on-proven-non-json-request"
NATIVE = {LEGACY, JSON_MEDIA}
PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
PINNED = {
    "flask-deprecated-apis": "python/flask/maintainability/deprecated/deprecated-apis",
    "avoid-accessing-request-in-wrong-handler": "python/flask/correctness/access-request-in-wrong-handler",
}


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, "-c", "user.name=Fixture Replay", "-c",
                           "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
                          check=True, capture_output=True).stdout


def put(repo, path, source):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source.encode() if isinstance(source, str) else source)


def commit(repo, note):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", note)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def new_repo(output, name):
    repo = output / name
    repo.mkdir()
    git(repo, "init", "-q")
    base = commit(repo, "Empty fixture base")
    return repo, base


def pinned_fixtures(output, upstream, requirements=None):
    repo, base = new_repo(output, "raw-declared" if requirements else "raw")
    if requirements:
        put(repo, "requirements.txt", requirements)
    inventory = {}
    for rule, stem in PINNED.items():
        yaml = git(upstream, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, "show", f"{PIN}:{stem}.py")
        assert re.search(rf"^\s*- id: {re.escape(rule)}\s*$", yaml.decode(), re.MULTILINE)
        ast.parse(source, filename=stem)
        path = f"pinned/{Path(stem).name}.py"
        put(repo, path, source)
        lines = source.decode().splitlines()
        anchors = [i + 1 for i, line in enumerate(lines, 1) if re.fullmatch(rf"\s*#\s*ruleid:\s*{re.escape(rule)}\s*", line)]
        inventory[rule] = {"upstream_definition": f"{stem}.yaml", "fixture_path": path,
                           "definition_sha256": hashlib.sha256(yaml).hexdigest(),
                           "fixture_sha256": hashlib.sha256(source).hexdigest(), "positive_lines": anchors}
    return repo, base, commit(repo, "Pinned upstream Flask fixtures"), inventory


def control_expected(profile, group, disposition):
    if disposition == "version_dependent":
        return profile[group]
    if disposition == "handles_removed_import":
        return "import_fallback" if profile[group] == "removed" else profile[group]
    if disposition == "wrong_media_branch":
        return profile["wrong_media"]
    if disposition == "wrong_media_catches_400_only":
        result = profile["wrong_media"]
        return "caught_400" if result == "400_bad_request" else result
    return disposition


def controls(output, name, profile):
    repo, base = new_repo(output, name)
    requirements = profile["requirements"]
    if requirements is not None:
        put(repo, "requirements.txt", requirements)
    put(repo, "probes/settings.json", '{"TESTING": false}\n')
    anchors = {}
    for path, group, disposition, source in PROBES:
        if disposition == "modern_replacement" and profile["flask"] in (None, "1.1.4"):
            continue
        ast.parse(source, filename=path)
        lines = [i for i, line in enumerate(source.splitlines(), 1) if line.endswith("# target")]
        assert len(lines) == 1, (path, lines)
        put(repo, path, source)
        anchors[path] = {"line": lines[0], "group": group,
                         "expected_api_behavior_from_sources": control_expected(profile, group, disposition)}
    return repo, base, commit(repo, f"Declared release profile {name}"), anchors


def observe(cli, repo, output, base, head, *, candidate=False):
    report = output / "report.json"
    report.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(output / "cache"))
    if candidate:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = ",".join(sorted(NATIVE))
    process = subprocess.run([cli, "diff", "--base", base, "--head", head, "--expected-head", head,
                              "--static-only", "--report-json", report], cwd=repo, capture_output=True,
                             env=env, timeout=50)
    assert report.is_file(), process.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    coverage = data.get("analysisCoverage", [])
    assert process.returncode == 0 or (process.returncode == 1 and coverage), process.stderr.decode()
    findings = []
    for finding in data["findings"]:
        location = finding["location"]
        findings.append([finding["source"].get("ruleId") or "", location["path"],
                         location["range"]["startLine"], finding["message"]])
    return {"fixture_head": head, "all_findings": sorted(findings),
            "finding_counts": dict(Counter(item[0] for item in findings)), "coverage": coverage}


def candidate_findings(run):
    return {(rule, path, line) for rule, path, line, _ in run["all_findings"] if rule in NATIVE}


def verify_candidate(run):
    expected = set()
    for path, anchor in run["anchors"].items():
        behavior = anchor["expected_api_behavior_from_sources"]
        if behavior in {"deprecated", "removed"}:
            expected.add((LEGACY, path, anchor["line"]))
        if behavior in {"400_bad_request", "415_unsupported_media_type"}:
            expected.add((JSON_MEDIA, path, anchor["line"]))
    actual = candidate_findings(run)
    assert actual == expected, {
        "profile": run["profile"], "unexpected": sorted(actual - expected),
        "missing": sorted(expected - actual),
    }
    assert not run["coverage"], run["coverage"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--compare-baseline", type=Path)
    parser.add_argument("--candidate", metavar="COMMIT")
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha256").hexdigest()
    if not args.candidate:
        assert digest == CLI_SHA256, digest
    with tempfile.TemporaryDirectory(prefix="autoreview-flask-release-fixtures-") as directory:
        output = Path(directory)
        repo, base, head, pinned = pinned_fixtures(output, args.upstream)
        runs = {"pinned": observe(args.cli, repo, output, base, head, candidate=bool(args.candidate))}
        for name, profile in PROFILES.items():
            repo, base, head, anchors = controls(output, name, profile)
            run = observe(args.cli, repo, output, base, head, candidate=bool(args.candidate))
            run["profile"] = profile
            run["anchors"] = anchors
            runs[name] = run
        if args.candidate:
            repo, base, head, _ = pinned_fixtures(output, args.upstream,
                                                 "Flask==2.3.0\nWerkzeug==2.3.0\n")
            runs["pinned_declared"] = observe(args.cli, repo, output, base, head, candidate=True)
            assert not candidate_findings(runs["pinned"]) and not runs["pinned"]["coverage"]
            expected = {(LEGACY, "pinned/deprecated-apis.py", line) for line in (1, 14, 35)}
            assert candidate_findings(runs["pinned_declared"]) == expected, runs["pinned_declared"]
            assert not runs["pinned_declared"]["coverage"]
            for name in PROFILES:
                verify_candidate(runs[name])
    if args.compare_baseline:
        before = json.loads(args.compare_baseline.read_bytes())
        for name, run in runs.items():
            for field in ("all_findings", "coverage", "anchors", "profile"):
                assert before["runs"][name].get(field) == run.get(field), (name, field)
    print(json.dumps({"semgrep_pin": PIN, "detector_commit": args.candidate or CHECKPOINT,
                      "cli_sha256": digest, "pinned": pinned,
                      "native_mapping_ids": sorted(NATIVE) if args.candidate else [],
                      "runs": runs}, indent=2))


if __name__ == "__main__":
    main()
