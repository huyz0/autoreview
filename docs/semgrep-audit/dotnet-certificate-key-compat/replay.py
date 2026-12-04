"""Replay the pinned .NET certificate compatibility rule and typed receiver controls."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from xml.etree import ElementTree

from fixtures import AUTHORED, BASE, LEGACY, MODERN


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DETECTOR = "3d4318cdbb33d37b2dfc8f23873d6dde050c5e8f"
CLI_SHA = "cf3124b819b18c6a6981ddb037c2bb7f3ba26d45e8191049fd509d80a0bed9f0"
STEM = "csharp/lang/security/cryptography/X509Certificate2-privkey"
UPSTREAM = "X509Certificate2-privkey"
RULE = "csharp-x509certificate2-obsolete-private-key"
IDS = (RULE, "csharp-httpclient-certificate-subject-only-validation")
RAW = "pins/raw/CertSelect.cs"
BOUND = "pins/bound/CertSelect.cs"
PREFIX = b"using System;\nusing System.Security.Cryptography.X509Certificates;\n"
ARCHIVED = {MODERN: {RULE: [10, 13, 44]}, LEGACY: {RULE: [10]}}
CANDIDATE = {MODERN: {RULE: [10, 13, 16, 19, 22, 25, 44]}, LEGACY: {RULE: [10]}}


def digest(source):
    if isinstance(source, str):
        source = source.encode()
    return hashlib.sha256(source).hexdigest()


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
    base = commit(root, f"Establish certificate replay baseline for {phase}")
    write(root, after)
    head = commit(root, f"Stage {phase} .NET certificate declarations")
    receipt = output / f"{phase}.json"
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", receipt],
        cwd=root, env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache"),
                           AUTOREVIEW_FIXTURE_RULE_IDS=",".join(IDS)),
        capture_output=True, timeout=45,
    )
    assert receipt.is_file(), run.stderr.decode(errors="replace")
    data = json.loads(receipt.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}, data["target"]
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode(errors="replace"))
    exact, other, evidence = {}, [], []
    for item in data["findings"]:
        rule = item["source"].get("ruleId")
        location = item["location"]
        path, line = location["path"], location["range"]["startLine"]
        if rule in IDS:
            exact.setdefault(path, {}).setdefault(rule, []).append(line)
            evidence.append({"rule": rule, "path": path, "line": line, "severity": item.get("severity"),
                             "related": [{"path": point["path"], "line": point["range"]["startLine"]}
                                         for point in item.get("relatedLocations", [])]})
        else:
            other.append({"rule": rule, "path": path, "line": line})
    for rules in exact.values():
        for lines in rules.values():
            lines.sort()
    assert exact == expected, (phase, exact, expected)
    assert all(item["severity"] == "low" for item in evidence), (phase, evidence)
    return {"base": base, "head": head, "analysis_coverage": coverage, "exact_native_hits": exact,
            "native_evidence": sorted(evidence, key=lambda item: (item["path"], item["line"])),
            "other_findings": sorted(other, key=lambda item: (item["path"], item["line"], item["rule"] or ""))}


def marks(raw, label):
    expression = re.compile(rb"//\s*" + label.encode() + rb":\s*" + UPSTREAM.encode() + rb"\s*$")
    return [index + 2 for index, line in enumerate(raw.splitlines()) if expression.search(line)]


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
    raw = git(args.upstream, "show", f"{PIN}:{STEM}.cs")
    yaml = git(args.upstream, "show", f"{PIN}:{STEM}.yaml")
    assert re.search(rb"\bid:\s*" + UPSTREAM.encode() + rb"[ \t]*$", yaml, re.MULTILINE)
    positives, clean = marks(raw, "ruleid"), marks(raw, "ok")
    assert (positives, clean) == ([19, 30], []), (positives, clean)
    bound = PREFIX + raw
    authored = {path: {"sha256": digest(source),
                       "anchors": [{"line": number, "contract": line.partition("// control: ")[2]}
                                   for number, line in enumerate(source.splitlines(), 1) if "// control: " in line]}
                for path, source in AUTHORED.items()}
    for path, rules in CANDIDATE.items():
        assert {item["line"] for item in authored[path]["anchors"]} >= set(rules[RULE])
    projects = {path: {"sha256": digest(source),
                       "framework": ElementTree.fromstring(source).findtext("./PropertyGroup/TargetFramework")}
                for path, source in BASE.items()}
    assert {project["framework"] for project in projects.values()} == {"net8.0", "net48"}
    with tempfile.TemporaryDirectory(prefix="autoreview-dotnet-certificate-") as directory:
        output = Path(directory)
        result = {"semgrep_pin": PIN, "detector_commit": args.candidate_commit or DETECTOR,
                  "cli_sha256": checksum, "scan_rule_ids": IDS,
                  "pinned": {"definition": STEM + ".yaml", "fixture": STEM + ".cs",
                             "upstream_rule_id": UPSTREAM, "native_id": RULE,
                             "raw_path": RAW, "bound_path": BOUND, "bound_prefix_lines": 2,
                             "definition_sha256": digest(yaml), "raw_sha256": digest(raw),
                             "bound_sha256": digest(bound), "positive_lines": positives, "clean_lines": clean},
                  "projects": projects, "authored": authored, "expected_bounded_candidate": CANDIDATE,
                  "runs": {"raw": report(args.cli, output, "raw", {}, {RAW: raw}, {}),
                           "bound": report(args.cli, output, "bound", {}, {BOUND: bound},
                                           {BOUND: {RULE: [21, 32]}}),
                           "authored": report(args.cli, output, "authored", BASE, AUTHORED,
                                              CANDIDATE if args.candidate_commit else ARCHIVED)}}
    if args.compare:
        assert json.loads(json.dumps(result)) == json.loads(args.compare.read_bytes()), "Receipt changed"
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
