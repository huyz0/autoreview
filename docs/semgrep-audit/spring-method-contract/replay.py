"""Replay pinned Spring RequestMapping syntax and bounded MVC application controls."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from xml.etree import ElementTree

from fixtures import AUTHORED, BASE, MODULE, PRIMARY


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DETECTOR = "cf0ef153b2969573f8a5dec3d0dafcab19bda86e"
CLI_SHA = "4d7ed5a33a092d856559b7a2f068dd358729f081874681abeac6cba7d23e5998"
STEM = "java/spring/security/unrestricted-request-mapping"
UPSTREAM = "unrestricted-request-mapping"
ADJACENT = ("java-spring-csrf-disabled", "java-sql-injection-taint",
            "java-sql-string-concat", "java-sql-runtime-text")
CANDIDATE = "java-spring-unrestricted-mutating-request-mapping"
RAW = "pin/raw/Controller.java"
BOUND = "pin/bound/Controller.java"
PREFIX = (b"import org.springframework.stereotype.Controller;\n"
          b"import org.springframework.web.bind.annotation.RequestMapping;\n"
          b"import org.springframework.web.bind.annotation.RequestMethod;\n")
EXPECTED = {PRIMARY: {CANDIDATE: [21, 26]}}
RELATED = {21: 23, 26: 28}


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


def report(cli, output, phase, before, after, ids, expected):
    root = output / phase
    root.mkdir()
    git(root, "init", "-q")
    write(root, before)
    base = commit(root, f"Establish Spring method fixture baseline for {phase}")
    write(root, after)
    head = commit(root, f"Stage {phase} Spring route declarations")
    receipt = output / f"{phase}.json"
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", receipt],
        cwd=root, env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache"),
                           AUTOREVIEW_FIXTURE_RULE_IDS=",".join(ids)),
        capture_output=True, timeout=45,
    )
    assert receipt.is_file(), run.stderr.decode(errors="replace")
    data = json.loads(receipt.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}, data["target"]
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == 0 and not coverage, (coverage, run.stderr.decode(errors="replace"))
    exact, other = {}, []
    support = []
    for item in data["findings"]:
        rule = item["source"].get("ruleId")
        location = item["location"]
        path, line = location["path"], location["range"]["startLine"]
        if rule in ids:
            exact.setdefault(path, {}).setdefault(rule, []).append(line)
            if rule == CANDIDATE:
                related = [(node["path"], node["range"]["startLine"])
                           for node in item.get("relatedLocations") or []]
                assert path == PRIMARY and related == [(PRIMARY, RELATED[line])], related
                support.append((path, line, related))
        else:
            other.append({"rule": rule, "path": path, "line": line})
    for rules in exact.values():
        for lines in rules.values():
            lines.sort()
    assert exact == expected, (phase, exact, expected)
    result = {"base": base, "head": head, "analysis_coverage": coverage, "exact_native_hits": exact,
              "other_findings": sorted(other, key=lambda e: (e["path"], e["line"], e["rule"] or ""))}
    if support:
        result["candidate_related_locations"] = sorted(support)
    return result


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
    raw = git(args.upstream, "show", f"{PIN}:{STEM}.java")
    yaml = git(args.upstream, "show", f"{PIN}:{STEM}.yaml")
    assert re.search(rb"\bid:\s*" + UPSTREAM.encode() + rb"[ \t]*$", yaml, re.MULTILINE)
    positives, clean = marks(raw, "ruleid"), marks(raw, "ok")
    assert (positives, clean) == ([7, 13], [23, 34]), (positives, clean)
    bound = PREFIX + raw
    ids = (*ADJACENT, CANDIDATE) if args.candidate_commit else ADJACENT
    pom = ElementTree.fromstring(BASE[MODULE + "/pom.xml"])
    parent = pom.find("{*}parent")
    assert (parent.findtext("{*}artifactId"), parent.findtext("{*}version")) == (
        "spring-boot-starter-parent", "3.4.0")
    dependencies = [item.findtext("{*}artifactId") for item in pom.findall(".//{*}dependency")]
    assert dependencies == ["spring-boot-starter-web", "spring-boot-starter-jdbc", "h2"]
    authored = {path: {"sha256": digest(source),
                       "anchors": [{"line": number, "contract": line.partition("// control: ")[2]}
                                   for number, line in enumerate(source.splitlines(), 1) if "// control: " in line]}
                for path, source in AUTHORED.items()}
    assert {item["line"] for item in authored[PRIMARY]["anchors"]} >= set(EXPECTED[PRIMARY][CANDIDATE])
    with tempfile.TemporaryDirectory(prefix="autoreview-spring-method-contract-") as directory:
        output = Path(directory)
        result = {"semgrep_pin": PIN, "detector_commit": args.candidate_commit or DETECTOR,
                  "cli_sha256": checksum, "scan_rule_ids": ids,
                  "pinned": {"definition": STEM + ".yaml", "fixture": STEM + ".java",
                             "upstream_rule_id": UPSTREAM,
                             "mapped_native_ids": [CANDIDATE] if args.candidate_commit else [],
                             "raw_path": RAW, "bound_path": BOUND, "bound_prefix_lines": 3,
                             "definition_sha256": digest(yaml), "raw_sha256": digest(raw),
                             "bound_sha256": digest(bound), "positive_lines": positives, "clean_lines": clean},
                  "project": {path: digest(source) for path, source in BASE.items()},
                  "authored": authored, "expected_bounded_candidate": EXPECTED,
                  "runs": {"raw": report(args.cli, output, "raw", {}, {RAW: raw}, ids, {}),
                           "bound": report(args.cli, output, "bound", {}, {BOUND: bound}, ids, {}),
                           "authored": report(args.cli, output, "authored", BASE, AUTHORED, ids,
                                              EXPECTED if args.candidate_commit else {})}}
    if args.compare:
        assert json.loads(json.dumps(result)) == json.loads(args.compare.read_bytes()), "Receipt changed"
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
