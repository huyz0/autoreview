"""Replay five pinned Flask role/API mappings with a verified test-built CLI."""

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

from fixtures import BODY, CACHE, DEPRECATED, JSON, PROBES, SESSION


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CHECKPOINT = "8dd5c82f3b5493536b26a64d381e1345112a8b23"
CLI_SHA256 = "b79344a0813432964e6eef9f0009869e35394eca8b1d85e5cc4577fb4be3f2fb"
MAPPINGS = {
    SESSION: ("best-practice/get-class-method-with-side-effects", "python-flask-get-mutates-session"),
    JSON: ("best-practice/use-jsonify", "python-flask-json-text-response"),
    CACHE: ("caching/query-string", "python-flask-cache-key-ignores-query"),
    BODY: ("correctness/access-request-in-wrong-handler", None),
    DEPRECATED: ("maintainability/deprecated/deprecated-apis", None),
}
EXACT = sorted(native_id for _, native_id in MAPPINGS.values() if native_id)


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, "-c", "user.name=Fixture Replay", "-c",
                           "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
                          check=True, capture_output=True).stdout


def put(repo, path, source):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source.encode() if isinstance(source, str) else source)


def commit(repo, name):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", name)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def stage(repo, upstream):
    pinned = {}
    for rule, (stem, native) in MAPPINGS.items():
        upstream_path = f"python/flask/{stem}"
        spec = git(upstream, "show", f"{PIN}:{upstream_path}.yaml")
        assert re.search(rf"^\s*- id: {re.escape(rule)}\s*$", spec.decode(), re.MULTILINE)
        source = git(upstream, "show", f"{PIN}:{upstream_path}.py")
        path = f"pinned/{Path(stem).name}.py"
        ast.parse(source, filename=path)
        put(repo, path, source)
        markers = {"ruleid": [], "ok": []}
        for i, row in enumerate(source.decode().splitlines(), 1):
            match = re.fullmatch(rf"\s*#\s*(ruleid|ok):\s*{re.escape(rule)}\s*", row)
            if match:
                markers[match[1]].append(i + 1)
        pinned[rule] = {"definition_path": f"{upstream_path}.yaml", "native_id": native, "fixture_path": path,
                        "fixture_sha256": hashlib.sha256(source).hexdigest(),
                        "definition_sha256": hashlib.sha256(spec).hexdigest(), "markers": markers}
    controls = {}
    for family, path, disposition, source in PROBES:
        ast.parse(source, filename=path)
        lines = [i for i, row in enumerate(source.splitlines(), 1) if row.endswith("# check")]
        assert len(lines) == 1, (path, lines)
        put(repo, path, source)
        controls[path] = {"upstream_id": family, "native_id": MAPPINGS[family][1],
                          "anchor": lines[0], "disposition": disposition}
    return pinned, controls


def observe(cli, repo, output, base, head):
    report = output / "report.json"
    run = subprocess.run([cli, "diff", "--base", base, "--head", head, "--expected-head", head,
                          "--static-only", "--report-json", report], cwd=repo, capture_output=True,
                         env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache"),
                                  AUTOREVIEW_FIXTURE_RULE_IDS=",".join(EXACT)))
    assert report.is_file(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == 0 or (run.returncode == 1 and coverage), run.stderr.decode()
    findings = []
    for item in data["findings"]:
        location = item["location"]
        findings.append([item["source"].get("ruleId") or "", location["path"],
                         location["range"]["startLine"], item["message"]])
    return sorted(f for f in findings if f[0] in EXACT), dict(Counter(f[0] for f in findings if f[0] not in EXACT)), coverage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--compare-baseline", type=Path)
    parser.add_argument("--candidate", metavar="COMMIT")
    args = parser.parse_args()
    if args.candidate and not args.compare_baseline:
        parser.error("candidate replay requires the recorded baseline")
    with args.cli.open("rb") as cli:
        digest = hashlib.file_digest(cli, "sha256").hexdigest()
    if not args.candidate:
        assert digest == CLI_SHA256, digest
    with tempfile.TemporaryDirectory(prefix="autoreview-flask-roles-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty Flask fixture base")
        pinned, controls = stage(repo, args.upstream)
        head = commit(repo, "Flask framework scope and API evidence")
        exact, other, coverage = observe(args.cli, repo, output, base, head)
    if args.compare_baseline:
        expected = json.loads(args.compare_baseline.read_bytes())
        if args.candidate:
            additions = [
                "get_blueprint_session", "get_function_session", "json_flask_provider",
                "cache_lazy_initialized", "cache_path_parameters", "cache_bound_blueprint",
                "cache_unrelated_feature_name",
            ]
            mapped = {tuple(row[:3]) for row in expected["exact_findings"]}
            for name in additions:
                path = f"controls/{name}.py"
                record = controls[path]
                mapped.add((record["native_id"], path, record["anchor"]))
            observed = {tuple(row[:3]) for row in exact}
            assert mapped == observed, {"missing": sorted(mapped - observed), "extra": sorted(observed - mapped)}
        else:
            assert expected["exact_findings"] == exact
            assert expected["other_finding_ids"] == other
        assert expected["coverage"] == coverage
    print(json.dumps({"semgrep_pin": PIN, "detector_commit": args.candidate or CHECKPOINT, "cli_sha256": digest,
                      "fixture_head": head, "pinned": pinned, "controls": controls,
                      "exact_finding_ids": EXACT, "exact_findings": exact,
                      "other_finding_ids": other, "coverage": coverage}, indent=2))


if __name__ == "__main__":
    main()
