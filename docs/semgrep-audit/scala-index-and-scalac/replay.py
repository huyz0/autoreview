"""Replay Scala index and sbt compiler diagnostic definitions with exact IDs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import ADJACENT_PATH, FILES, SBT


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DETECTOR = "0de360f4d1dfd4944232a13b7468ef44e3efd4df"
CLI_SHA = "2f5c2af021485baa9cabf8300c560e4d0ce2dd4f8e24e6d6a326d8e7cfae8d60"
PLAY_SESSION = "scala-play-session-cookie-secure-disabled"
PLAY_CSRF = "scala-play-csrf-bypass-header-without-content-type-protection"
SCAN_IDS = (PLAY_SESSION, PLAY_CSRF)
PINS = {
    "positive-number-index-of": (
        "scala/lang/correctness/positive-number-index-of", ".scala", [6, 14], [23, 31],
    ),
    "scalac-debug": ("scala/lang/security/audit/scalac-debug", ".sbt", [20, 38], [15, 32]),
}


def digest(source):
    return hashlib.sha256(source.encode() if isinstance(source, str) else source).hexdigest()


def git(root, *args):
    return subprocess.run(
        ["git", "-C", root, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        env=dict(os.environ, GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
                 GIT_COMMITTER_DATE="2026-01-01T00:00:00Z"),
        capture_output=True, check=True, timeout=20,
    ).stdout


def commit(root, message):
    git(root, "add", "--all")
    git(root, "commit", "--allow-empty", "-qm", message)
    return git(root, "rev-parse", "HEAD").decode().strip()


def put(root, sources):
    for path, source in sources.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.encode() if isinstance(source, str) else source)


def report(cli, output, phase, before, after):
    root = output / phase
    root.mkdir()
    git(root, "init", "-q")
    put(root, before)
    base = commit(root, f"Establish Scala module metadata for {phase}")
    put(root, after)
    head = commit(root, f"Stage {phase} Scala fixtures")
    receipt = output / "report.json"
    receipt.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", receipt],
        cwd=root, env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache"),
                           AUTOREVIEW_FIXTURE_RULE_IDS=",".join(SCAN_IDS)),
        capture_output=True, timeout=70,
    )
    assert receipt.is_file(), run.stderr.decode(errors="replace")
    data = json.loads(receipt.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}, data["target"]
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode(errors="replace"))
    findings = [{"rule": item["source"].get("ruleId"), "path": item["location"]["path"],
                 "line": item["location"]["range"]["startLine"]} for item in data["findings"]]
    exact = [(item["rule"], item["path"], item["line"]) for item in findings if item["rule"] in SCAN_IDS]
    expected = [(PLAY_SESSION, ADJACENT_PATH, 1)] if phase == "authored" else []
    assert exact == expected, (phase, exact, expected)
    return {"base": base, "head": head, "analysis_coverage": coverage,
            "exact_adjacent_hits": exact,
            "other_findings": sorted([item for item in findings if item["rule"] not in SCAN_IDS],
                                     key=lambda item: (item["path"], item["line"], item["rule"] or ""))}


def markers(raw, rule, label):
    pattern = re.compile(rb"//\s*" + label.encode() + rb":\s*" + rule.encode() + rb"\s*$")
    return [line + 1 for line, content in enumerate(raw.splitlines(), 1) if pattern.search(content)]


def pinned(upstream):
    files, evidence = {}, {}
    for rule, (stem, suffix, positives, clean) in PINS.items():
        fixture = stem + suffix
        definition = stem + ".yaml"
        raw = git(upstream, "show", f"{PIN}:{fixture}")
        yaml = git(upstream, "show", f"{PIN}:{definition}")
        assert re.search(rb"\bid:\s*" + rule.encode() + rb"[ \t]*$", yaml, re.MULTILINE)
        assert (markers(raw, rule, "ruleid"), markers(raw, rule, "ok")) == (positives, clean)
        path = f"pins/{rule}/{rule}{suffix}"
        files[path] = raw
        evidence[rule] = {"definition": definition, "fixture": fixture, "replay_path": path,
                          "definition_sha256": digest(yaml), "fixture_sha256": digest(raw),
                          "positive_lines": positives, "clean_lines": clean, "mapped_native_ids": []}
    return files, evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        checksum = hashlib.file_digest(binary, "sha256").hexdigest()
    assert checksum == CLI_SHA, checksum
    pins, evidence = pinned(args.upstream)
    metadata = {f"typed/sbt/{name}/project/build.properties": "sbt.version=1.9.9\n" for name in SBT}
    metadata["typed/index/project/build.properties"] = "sbt.version=1.9.9\n"
    metadata["typed/index/build.sbt"] = 'ThisBuild / scalaVersion := "2.13.8"\n'
    controls = {path: {
        "sha256": digest(source),
        "anchors": [{"line": line, "contract": text.partition("// control: ")[2]}
                    for line, text in enumerate(source.splitlines(), 1) if "// control: " in text],
    } for path, source in FILES.items()}
    with tempfile.TemporaryDirectory(prefix="autoreview-scala-options-") as directory:
        output = Path(directory)
        result = {"semgrep_pin": PIN, "detector_commit": DETECTOR, "cli_sha256": checksum,
                  "scan_rule_ids": SCAN_IDS, "pinned": evidence, "controls": controls,
                  "metadata": {path: digest(source) for path, source in metadata.items()},
                  "runs": {"raw": report(args.cli, output, "raw", {}, pins),
                           "authored": report(args.cli, output, "authored", metadata, FILES)}}
    if args.compare:
        assert json.loads(json.dumps(result)) == json.loads(args.compare.read_bytes()), "Receipt changed"
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
