"""Replay the pinned digest encoding fixture and exact fixed-width controls."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import FILES


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DETECTOR = "008a0168e55fbc85e93e703c3c4690bb72384d80"
CLI_SHA = "a8b037fcd257229ef9bc6d68b2bc6b7a47aba3edbe7cc75888611688db41dd62"
STEM = "java/lang/security/audit/bad-hexa-conversion"
RULE = "bad-hexa-conversion"
NATIVE = "java-digest-hex-missing-byte-padding"
PINNED = "pins/testcode/crypto/BadHexa.java"
ENCODING = "controls/audit/encoding/DigestText.java"
EXPECTED = {
    "pinned": [(PINNED, 34)],
    "authored": [(ENCODING, 12), (ENCODING, 19), (ENCODING, 26)],
}


def digest(source):
    return hashlib.sha256(source.encode() if isinstance(source, str) else source).hexdigest()


def git(root, *args):
    return subprocess.run(
        ["git", "-C", root, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
         "-c", "maintenance.auto=false", "-c", "gc.auto=0", *args],
        env=dict(os.environ, GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
                 GIT_COMMITTER_DATE="2026-01-01T00:00:00Z"),
        capture_output=True, check=True, timeout=20,
    ).stdout


def commit(root, message):
    git(root, "add", "--all")
    git(root, "commit", "--allow-empty", "-qm", message)
    return git(root, "rev-parse", "HEAD").decode().strip()


def location(item):
    return {"path": item["path"], "line": item["range"]["startLine"]}


def report(cli, output, phase, sources, candidate):
    root = output / phase
    root.mkdir()
    git(root, "init", "-q")
    base = commit(root, "Empty base for Java digest hex replay")
    for path, source in sources.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.encode() if isinstance(source, str) else source)
    head = commit(root, f"Stage {phase} digest hex evidence")
    receipt = output / "report.json"
    receipt.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", receipt],
        cwd=root, env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache"),
                           AUTOREVIEW_FIXTURE_RULE_IDS=NATIVE),
        capture_output=True, timeout=80,
    )
    assert receipt.is_file(), run.stderr.decode(errors="replace")
    data = json.loads(receipt.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}, data["target"]
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode(errors="replace"))

    hits, incidental = [], []
    for finding in data["findings"]:
        hit = {"rule": finding["source"].get("ruleId"), **location(finding["location"])}
        if hit["rule"] == NATIVE:
            hit["related"] = [location(item) for item in finding.get("relatedLocations", [])]
            hits.append(hit)
        else:
            incidental.append(hit)
    hits.sort(key=lambda hit: (hit["path"], hit["line"]))
    actual = [(hit["path"], hit["line"]) for hit in hits]
    expected = EXPECTED[phase]
    if candidate and phase == "authored":
        expected = expected + [(ENCODING, line) for line in (33, 40, 48, 99)]
    assert actual == expected, (phase, actual, expected)
    assert not coverage, coverage
    if candidate and phase == "authored":
        sites = {hit["line"]: [location["line"] for location in hit["related"]] for hit in hits}
        assert 47 in sites[48] and 98 in sites[99], sites
    return {"base": base, "head": head, "analysis_coverage": coverage,
            "exact_native_hits": hits,
            "other_findings": sorted(incidental, key=lambda hit: (hit["path"], hit["line"], hit["rule"] or ""))}


def markers(raw, label):
    regex = re.compile(rb"//\s*" + label.encode() + rb":\s*" + RULE.encode() + rb"\s*$")
    return [line + 1 for line, value in enumerate(raw.splitlines(), 1) if regex.search(value)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--candidate-sha")
    args = parser.parse_args()
    assert git(args.upstream, "rev-parse", "HEAD").decode().strip() == PIN
    with args.cli.open("rb") as binary:
        checksum = hashlib.file_digest(binary, "sha256").hexdigest()
    if not args.candidate_sha:
        assert checksum == CLI_SHA, checksum
    raw = git(args.upstream, "show", f"{PIN}:{STEM}.java")
    yaml = git(args.upstream, "show", f"{PIN}:{STEM}.yaml")
    assert re.search(rb"\bid:\s*" + RULE.encode() + rb"[ \t]*$", yaml, re.MULTILINE)
    positive, clean = markers(raw, "ruleid"), markers(raw, "ok")
    assert (positive, clean) == ([28], [15]), (positive, clean)
    pin = {"upstream_definition": STEM + ".yaml", "upstream_fixture": STEM + ".java",
           "upstream_rule_id": RULE, "native_rule_id": NATIVE, "replay_path": PINNED,
           "definition_sha256": digest(yaml), "fixture_sha256": digest(raw),
           "positive_statement_lines": positive, "clean_statement_lines": clean}
    controls = {path: {
        "sha256": digest(source),
        "anchors": [{"line": line, "contract": text.partition("// control: ")[2]}
                    for line, text in enumerate(source.splitlines(), 1) if "// control: " in text],
    } for path, source in FILES.items()}
    with tempfile.TemporaryDirectory(prefix="autoreview-java-hex-") as directory:
        output = Path(directory)
        result = {"semgrep_pin": PIN, "detector_commit": args.candidate_sha or DETECTOR, "cli_sha256": checksum,
                  "pinned": pin, "controls": controls,
                  "runs": {"pinned": report(args.cli, output, "pinned", {PINNED: raw}, bool(args.candidate_sha)),
                           "authored": report(args.cli, output, "authored", FILES, bool(args.candidate_sha))}}
    if args.compare:
        assert result == json.loads(args.compare.read_bytes()), "Receipt differs"
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
