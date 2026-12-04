"""Replay exact wildcard CORS findings across FastAPI and Starlette registrations."""

import argparse
import ast
from collections import Counter
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import CONTROLS, source


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DETECTOR = "bde00596c9f62cf586b4adb3b0cfe13f5bea23df"
CLI_SHA = "6f5e81def4a005e131eea24b1d9273b5b60fcdcd9b92ff7a4f01afdcfd5032e0"
STEM = "python/fastapi/security/wildcard-cors"
PIN_ID = "wildcard-cors"
NATIVE = "python-asgi-cors-wildcard-origins"


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        check=True, capture_output=True, timeout=15,
    ).stdout


def commit(repo, note):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", note)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def put(repo, path, content):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content.encode() if isinstance(content, str) else content)


def stage(repo, upstream, extended):
    yaml = git(upstream, "show", f"{PIN}:{STEM}.yaml")
    raw = git(upstream, "show", f"{PIN}:{STEM}.py")
    assert re.findall(rb"^  - id: (.+)$", yaml, re.MULTILINE) == [PIN_ID.encode()]
    ast.parse(raw, filename=f"{STEM}.py")
    raw_path = "pinned/wildcard-cors.py"
    normalized_path = "normalized/wildcard-cors.py"
    put(repo, raw_path, raw)
    normalized = raw.replace(b"    allow=", b"    allow_headers=")
    assert normalized != raw and normalized.count(b"\n") == raw.count(b"\n")
    ast.parse(normalized, filename=normalized_path)
    put(repo, normalized_path, normalized)
    markers = {"ruleid": [], "ok": []}
    for index, line in enumerate(raw.decode().splitlines(), 1):
        match = re.fullmatch(r"\s*# (ruleid|ok): wildcard-cors", line)
        if match:
            markers[match[1]].append(index + 1)
    assert markers == {"ruleid": [12, 21], "ok": [30, 38]}, markers
    expected = [[path, line] for path in (raw_path, normalized_path) for line in markers["ruleid"]]
    staged = {}
    for name in CONTROLS:
        path = f"controls/{name}"
        content = source(name)
        ast.parse(content, filename=path)
        put(repo, path, content)
        markers_by_line = {}
        for index, line in enumerate(content.splitlines(), 1):
            note = line.partition("  # ")[2]
            if note:
                markers_by_line[str(index)] = note
            if note == "native cors" or (extended and note == "extended cors"):
                expected.append([path, index])
        staged[path] = {"sha256": sha256(content.encode()).hexdigest(), "anchors": markers_by_line}
    return {
        "definition": f"{STEM}.yaml",
        "source": f"{STEM}.py",
        "definition_sha256": sha256(yaml).hexdigest(),
        "raw_sha256": sha256(raw).hexdigest(),
        "normalized_sha256": sha256(normalized).hexdigest(),
        "markers": markers,
    }, staged, sorted(expected)


def run(cli, repo, output, base, head, expected):
    report = output / "report.json"
    report.unlink(missing_ok=True)
    process = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=repo, capture_output=True, timeout=70,
        env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache"), AUTOREVIEW_FIXTURE_RULE_IDS=NATIVE),
    )
    assert report.is_file(), process.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}
    coverage = data.get("analysisCoverage", [])
    assert process.returncode == 0 or (process.returncode == 1 and coverage), process.stderr.decode()
    all_hits = sorted([
        [finding["source"].get("ruleId", ""), finding["location"]["path"],
         finding["location"]["range"]["startLine"]]
        for finding in data["findings"]
    ])
    hits = [[path, line] for rule, path, line in all_hits if rule == NATIVE]
    assert hits == expected, {"expected": expected, "actual": hits}
    return {
        "fixture_head": head,
        "exact_native_findings": hits,
        "other_findings": [hit for hit in all_hits if hit[0] != NATIVE],
        "other_counts": dict(sorted(Counter(hit[0] for hit in all_hits if hit[0] != NATIVE).items())),
        "analysis_coverage": coverage,
    }


def main():
    cli_type = lambda value: Path(value).resolve(strict=True)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=cli_type)
    parser.add_argument("upstream", type=cli_type)
    parser.add_argument("--compare-baseline", type=Path)
    parser.add_argument("--candidate-commit")
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    if not args.candidate_commit:
        assert digest == CLI_SHA, digest
    names = git(args.upstream, "grep", "-liE", "fastapi|starlette", PIN, "--",
                ":(glob)**/*.yaml", ":(glob)**/*.yml").decode().splitlines()
    assert names == [f"{PIN}:{STEM}.yaml"], names
    with tempfile.TemporaryDirectory(prefix="autoreview-fastapi-response-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        pinned, controls, expected = stage(repo, args.upstream, bool(args.candidate_commit))
        put(repo, "requirements.txt", "fastapi==0.115.12\nstarlette==0.46.2\npydantic==2.11.4\n")
        exact = commit(repo, "Tagged FastAPI and Starlette fixtures")
        release = run(args.cli, repo, output, base, exact, expected)
        put(repo, "requirements.txt", "fastapi>=0.115\nstarlette>=0.40\npydantic>=2.1\n")
        unresolved = commit(repo, "Unresolved runtime dependency fixture")
        ranged = run(args.cli, repo, output, base, unresolved, expected)
    result = {"tagged_runtime": release, "unresolved_runtime": ranged}
    receipt = {"detector_commit": args.candidate_commit or DETECTOR, "cli_sha256": digest, "semgrep_pin": PIN,
               "pinned": pinned, "native_rule": NATIVE, "controls": controls, "results": result}
    if args.compare_baseline:
        prior = json.loads(args.compare_baseline.read_bytes())
        for key in ("semgrep_pin", "pinned", "controls", "native_rule"):
            assert prior[key] == receipt[key], key
        for profile, observed in result.items():
            for key in ("other_findings", "analysis_coverage"):
                assert prior["results"][profile][key] == observed[key], (profile, key)
            before = {tuple(hit) for hit in prior["results"][profile]["exact_native_findings"]}
            after = {tuple(hit) for hit in observed["exact_native_findings"]}
            assert before <= after, (profile, before - after)
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
