"""Replay the exact static contract for a receive blocked by its peer's mutex."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from mutex_contract import LOCKS, SOURCE


CHECKPOINT = "5499f7c79e4be074144b8e606739da0668d94b33"
CLI_SHA256 = "c2143417497e9b32deae8d9923a6978a56db4a0af2082e74580c9a48f53cc568"
PREVIOUS_EVIDENCE = "3bae0a21a9d061a9fa635417eabefb324e602f2e"
RULE = "go-channel-receive-blocked-by-held-mutex"
DIRECT_PATH = "mutex/contract.go"
METHOD_PATH = "locks/locks.go"
PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
PIN_ID = "channel-guarded-with-mutex"
PIN_PATH = f"go/lang/best-practice/{PIN_ID}"


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        env=dict(os.environ, GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
                 GIT_COMMITTER_DATE="2026-01-01T00:00:00Z"),
        check=True, capture_output=True, timeout=15,
    ).stdout


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def anchors():
    result = []
    name = None
    for number, line in enumerate(SOURCE.splitlines(), 1):
        function = re.match(r"func (\w+)\(", line)
        if function:
            name = function[1]
        marker = re.search(r"// mutex-contract: (\w+)$", line)
        if marker:
            assert name is not None
            result.append({"function": name, "classification": marker[1], "line": number})
    assert {item["classification"] for item in result} == {
        "positive", "clean", "unresolved", "extension"
    }
    return result


def pinned_fixture(upstream):
    definition = git(upstream, "show", f"{PIN}:{PIN_PATH}.yaml")
    fixture = git(upstream, "show", f"{PIN}:{PIN_PATH}.go")
    assert re.findall(rb"^\s*- id: (.+)$", definition, re.M) == [PIN_ID.encode()]
    markers = {label: [index + 2 for index, line in enumerate(fixture.decode().splitlines())
                       if line.strip() == f"// {label}: {PIN_ID}"] for label in ("ruleid", "ok")}
    assert markers == {"ruleid": [29], "ok": [16]}, markers
    return fixture, {"pin": PIN, "definition": f"{PIN_PATH}.yaml", "id": PIN_ID,
                     "path": f"{PIN_PATH}.go", "definition_sha256": hashlib.sha256(definition).hexdigest(),
                     "source_sha256": hashlib.sha256(fixture).hexdigest(), "markers": markers}


def run(cli, root, use_candidate_rule, raw):
    repo = root / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "go.mod").write_text("module example.invalid/concurrency-proof\n\ngo 1.23\n")
    base = commit(repo, "Declare Go 1.23 fixture module")
    sources = {DIRECT_PATH: SOURCE.encode(), METHOD_PATH: LOCKS.encode()}
    if raw is not None:
        sources[f"pinned/{PIN_ID}.go"] = raw
    for relative, source in sources.items():
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(source)
    subprocess.run(["gofmt", "-e", *sources], cwd=repo, check=True,
                   stdout=subprocess.DEVNULL, timeout=15)
    head = commit(repo, "Static mutex and channel ownership controls")
    report_file = root / "report.json"
    environment = dict(os.environ, XDG_CACHE_HOME=str(root / "cache"))
    environment.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if use_candidate_rule:
        environment["AUTOREVIEW_FIXTURE_RULE_IDS"] = RULE
    proc = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--aspects", "correctness", "--static-only", "--report-json", report_file],
        cwd=repo, env=environment, capture_output=True, timeout=75,
    )
    assert report_file.is_file(), proc.stderr.decode(errors="replace")
    report = json.loads(report_file.read_bytes())
    assert report["target"]["commits"] == {"base": base, "head": head}, report["target"]
    coverage = report.get("analysisCoverage", [])
    assert proc.returncode == (1 if coverage else 0), (proc.returncode, proc.stderr.decode())
    hits, incidental = [], []
    for item in report["findings"]:
        native = item["source"].get("ruleId")
        site = item["location"]
        match = {"rule": native, "path": site["path"], "line": site["range"]["startLine"]}
        (hits if native == RULE else incidental).append(match)
    key = lambda hit: (hit["path"], hit["line"], hit["rule"] or "")
    return {"base": base, "head": head, "hits": sorted(hits, key=key),
            "other_findings": sorted(incidental, key=key),
            "other_finding_counts": Counter(item["rule"] or "unmapped" for item in incidental),
            "analysis_coverage": coverage}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--candidate-commit")
    parser.add_argument("--upstream", type=Path)
    parser.add_argument("--include-extensions", action="store_true")
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    if args.include_extensions and not args.candidate_commit:
        parser.error("--include-extensions requires --candidate-commit")
    if args.candidate_commit and not args.upstream:
        parser.error("--candidate-commit requires --upstream")
    with args.cli.open("rb") as binary:
        checksum = hashlib.file_digest(binary, "sha256").hexdigest()
    if not args.candidate_commit:
        assert checksum == CLI_SHA256, checksum
    sites = anchors()
    raw, pinned = pinned_fixture(args.upstream) if args.upstream else (None, None)
    with tempfile.TemporaryDirectory(prefix="autoreview-go-mutex-channel-") as directory:
        observation = run(args.cli, Path(directory), bool(args.candidate_commit), raw)
    expected = set()
    if args.candidate_commit:
        labels = {"positive", "extension"} if args.include_extensions else {"positive"}
        expected.update((DIRECT_PATH, site["line"]) for site in sites
                        if site["classification"] in labels)
        if args.include_extensions:
            expected.add((METHOD_PATH, 23))
    observed = [(hit["path"], hit["line"]) for hit in observation["hits"]]
    assert len(observed) == len(expected) and set(observed) == expected, (observed, expected)
    coverage = observation["analysis_coverage"]
    expected_skips = [("call-sequence", "verified_source_unmodeled", "go-project-error-result-unobserved",
                       f"pinned/{PIN_ID}.go", line) for line in (17, 32)] if raw else []
    observed_skips = [(item["analyzer"], item["reason"], item["rule"], item["path"], item["line"])
                      for item in coverage]
    assert sorted(observed_skips) == expected_skips, coverage
    result = {
        "detector_commit": args.candidate_commit or CHECKPOINT, "cli_sha256": checksum,
        "previous_fixture_commit": PREVIOUS_EVIDENCE, "proposed_rule": RULE,
        "sources": {
            relative: hashlib.sha256(data.encode()).hexdigest()
            for relative, data in ((DIRECT_PATH, SOURCE), (METHOD_PATH, LOCKS))
        },
        "direct_contract": sites, "existing_method_alias_extension_line": 23,
        "observation": observation,
    }
    if pinned:
        result["pinned"] = pinned
    if args.compare:
        assert result == json.loads(args.compare.read_bytes()), "Exact receipt changed"
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
