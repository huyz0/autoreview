"""Replay the pinned MVC example and modern ASP.NET Core policy controls."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import CASES, project


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CHECKPOINT = "474e7aa0d627b446f0cfdad49def653c3e177052"
CLI_SHA256 = "f7c2d2f49c4a3e52ad741d419e592dd31880f1d8da54313ae043c6cac6f3b5d2"
UPSTREAM = "csharp/dotnet/security/mvc-missing-antiforgery"
RULE = "mvc-missing-antiforgery"
NATIVE = "csharp-aspnet-mvc-cookie-form-missing-antiforgery"


def digest(source):
    return hashlib.sha256(source.encode() if isinstance(source, str) else source).hexdigest()


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        env=dict(os.environ, GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
                 GIT_COMMITTER_DATE="2026-01-01T00:00:00Z"),
        capture_output=True, check=True, timeout=16,
    ).stdout


def put(repo, relative, source):
    target = repo / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source.encode() if isinstance(source, str) else source)


def commit(repo, note):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", note)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def repo_at(output, name):
    repo = output / name
    repo.mkdir()
    git(repo, "init", "-q")
    return repo


def report(cli, repo, root, base, note, candidate):
    head = commit(repo, note)
    report_file = root / "report.json"
    report_file.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(root / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if candidate:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = NATIVE
    scan = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report_file],
        cwd=repo, env=env, capture_output=True, timeout=70,
    )
    assert report_file.is_file(), scan.stderr.decode(errors="replace")
    data = json.loads(report_file.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}, data["target"]
    coverage = data.get("analysisCoverage", [])
    assert scan.returncode == (1 if coverage else 0), (scan.returncode, scan.stderr.decode())
    findings = [{
        "rule": item["source"].get("ruleId") or "unmapped",
        "tool": item["source"]["tool"],
        "path": item["location"]["path"],
        "line": item["location"]["range"]["startLine"],
    } for item in data["findings"]]
    return {
        "base": base, "head": head,
        "other_findings": sorted(findings, key=lambda item: (item["path"], item["line"], item["rule"])),
        "other_finding_counts": Counter(item["rule"] for item in findings),
        "analysis_coverage": coverage,
    }


def markers(source, label):
    marker = re.compile(rf"//\s*{label}:\s*{RULE}\s*$")
    return [index + 1 for index, line in enumerate(source.decode().splitlines(), 1)
            if marker.search(line)]


def authored_replay(cli, output, candidate):
    repo = repo_at(output, "authored")
    evidence = {}
    for name, files in CASES.items():
        manifest_name = f"{name}/{name}.csproj"
        manifest = project(name)
        put(repo, manifest_name, manifest)
        evidence[name] = {"manifest_path": manifest_name, "manifest_sha256": digest(manifest),
                          "source": {}}
    base = commit(repo, "Declare independent stock ASP.NET Core 8 applications")
    for name, files in CASES.items():
        for relative, source in files.items():
            path = f"{name}/{relative}"
            put(repo, path, source)
            evidence[name]["source"][path] = {
                "sha256": digest(source),
                "anchors": [{
                    "line": idx,
                    "framework_contract": line.partition("// control: ")[2],
                } for idx, line in enumerate(source.splitlines(), 1) if "// control: " in line],
            }
    return evidence, report(cli, repo, output, base, "Static MVC and minimal route controls", candidate)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--candidate")
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        checksum = hashlib.file_digest(binary, "sha256").hexdigest()
    if not args.candidate:
        assert checksum == CLI_SHA256, checksum
    source = git(args.upstream, "show", f"{PIN}:{UPSTREAM}.cs")
    definition = git(args.upstream, "show", f"{PIN}:{UPSTREAM}.yaml")
    assert re.search(rb"\bid:\s*" + RULE.encode() + rb"[ \t]*$", definition, re.MULTILINE)
    pin_path = f"upstream/{RULE}.cs"
    pin = {
        "upstream_definition": UPSTREAM + ".yaml",
        "upstream_fixture": UPSTREAM + ".cs",
        "definition_sha256": digest(definition), "fixture_sha256": digest(source),
        "upstream_rule": RULE, "replay_path": pin_path,
        "mapped_native_rule_ids": [NATIVE] if args.candidate else [],
        "positive_anchors": markers(source, "ruleid"), "clean_anchors": markers(source, "ok"),
    }
    assert pin["positive_anchors"] == [20, 26] and pin["clean_anchors"] == [32, 39, 47], pin
    with tempfile.TemporaryDirectory(prefix="autoreview-aspnet-antiforgery-") as directory:
        output = Path(directory)
        raw = repo_at(output, "pinned")
        base = commit(raw, "Unmodified pinned example base")
        put(raw, pin_path, source)
        baseline = report(args.cli, raw, output, base, "Unmodified pinned MVC controller", args.candidate)
        controls, authored = authored_replay(args.cli, output, args.candidate)
    if args.candidate:
        def hits(report):
            return [(item["path"], item["line"]) for item in report["other_findings"]
                    if item["rule"] == NATIVE]

        expected = [(f"{case}/Controllers/PreferencesController.cs", line) for case, line in (
            ("mvc-action-policies", 18), ("mvc-action-policies", 41), ("mvc-global-policy", 25),
            ("mvc-lookalike-filter", 18), ("mvc-web-template", 18),
        )]
        assert not hits(baseline), hits(baseline)
        assert hits(authored) == expected, (hits(authored), expected)
        assert not baseline["analysis_coverage"] and not authored["analysis_coverage"]
    result = {"semgrep_pin": PIN, "detector_commit": args.candidate or CHECKPOINT, "cli_sha256": checksum,
              "pin": pin, "controls": controls,
              "runs": {"pinned": baseline, "authored": authored}}
    if args.compare:
        assert result == json.loads(args.compare.read_bytes()), "Exact receipt changed"
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
