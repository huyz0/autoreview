"""Distinguish three pinned rules from nearby deterministic native smells."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import ASSERTS, AUTHORED, JAVA, JS_FINALLY, PYTHON_FINALLY, RUBY_ENSURE


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DETECTOR = "50f9793d0d629b342869e298e402bf75359d7376"
CLI_SHA = "228f63ee692e21ae5636249c6a501c9420f1f215c83035d6382c48e7a5e8a328"
SMELL_COMMIT = "d978e22782d32313a2e9c6dd1c481ff89444f123"
SMELL_FAMILY = "crates/core/rule-families/design-and-reliability.yml"
SMELL_FAMILY_SHA = "ae2194368bd24a9801ad610f51ee9bee48b06cc32fee735169c351eb2409c875"
SELF_COMPARISON = "java-self-comparison"
DISCARDED = "python-test-discarded-equality"
PYTHON_TRANSFER = "python-control-flow-exits-finally"
REPEATED = "java-repeated-logical-operand"
ASSERT_TRUE = "python-constant-success-assertion"
JS_RETURN = "javascript-return-in-finally"
RUBY_RETURN = "ruby-return-in-ensure"
IDS = (SELF_COMPARISON, DISCARDED, PYTHON_TRANSFER, REPEATED, ASSERT_TRUE, JS_RETURN, RUBY_RETURN)
PINS = (
    ("java/lang/correctness/eqeq", "java", SELF_COMPARISON, [8, 13, 19], [], [8, 13]),
    ("python/lang/correctness/test-is-missing-assert", "py", DISCARDED,
     [7, 10], [13, 16, 19, 22, 25, 28, 32, 35, 38, 41, 44], [7, 10]),
    ("python/correctness/suppressed-exception-handling-finally-break", "py", PYTHON_TRANSFER,
     [4, 18, 31, 45, 69], [59], [10, 24]),
)
ARCHIVED = {JAVA: {SELF_COMPARISON: [11]}, ASSERTS: {DISCARDED: [4]}, PYTHON_FINALLY: {PYTHON_TRANSFER: [5]}}
INTEGRATED = {
    JAVA: {SELF_COMPARISON: [11], REPEATED: [3, 7]},
    ASSERTS: {DISCARDED: [4], ASSERT_TRUE: [8]},
    PYTHON_FINALLY: {PYTHON_TRANSFER: [5]},
    JS_FINALLY: {JS_RETURN: [5]},
    RUBY_ENSURE: {RUBY_RETURN: [4]},
}


def digest(source):
    return hashlib.sha256(source.encode() if isinstance(source, str) else source).hexdigest()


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


def report(cli, output, phase, files, expected):
    root = output / phase
    root.mkdir()
    git(root, "init", "-q")
    base = commit(root, f"Establish {phase} smell control baseline")
    for path, source in files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.encode() if isinstance(source, str) else source)
    head = commit(root, f"Stage {phase} smell controls")
    receipt = output / f"{phase}.json"
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--aspects", "design,correctness", "--report-json", receipt],
        cwd=root, env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache"),
                           AUTOREVIEW_FIXTURE_RULE_IDS=",".join(IDS)),
        capture_output=True, timeout=45,
    )
    assert receipt.is_file(), run.stderr.decode(errors="replace")
    data = json.loads(receipt.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}, data["target"]
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode(errors="replace"))
    exact, other = {}, []
    for item in data["findings"]:
        rule = item["source"].get("ruleId")
        location = item["location"]
        path, line = location["path"], location["range"]["startLine"]
        if rule in IDS:
            exact.setdefault(path, {}).setdefault(rule, []).append(line)
        else:
            other.append({"rule": rule, "path": path, "line": line})
    for rules in exact.values():
        for lines in rules.values():
            lines.sort()
    assert exact == expected, (phase, exact, expected)
    return {"base": base, "head": head, "analysis_coverage": coverage, "exact_native_hits": exact,
            "other_findings": sorted(other, key=lambda item: (item["path"], item["line"], item["rule"] or ""))}


def markers(raw, marker, rule):
    expression = re.compile(rb"^\s*(?://|#)\s*" + marker + rb":\s*" + rule.encode() + rb"\s*$")
    return [index + 2 for index, line in enumerate(raw.splitlines()) if expression.search(line)]


def pinned(upstream):
    source, metadata, expected = {}, {}, {}
    for stem, extension, native, positives, clean, hits in PINS:
        rule = stem.rsplit("/", 1)[-1]
        definition, fixture = stem + ".yaml", stem + "." + extension
        yaml = git(upstream, "show", f"{PIN}:{definition}")
        raw = git(upstream, "show", f"{PIN}:{fixture}")
        assert re.search(rb"\bid:\s*" + rule.encode() + rb"[ \t]*$", yaml, re.MULTILINE)
        assert markers(raw, b"ruleid", rule) == positives
        assert markers(raw, b"ok", rule) == clean
        path = "pins/" + fixture
        source[path] = raw
        expected[path] = {native: hits}
        metadata[rule] = {"upstream_path": definition, "definition_sha256": digest(yaml), "fixture": fixture,
                          "raw_sha256": digest(raw), "path": path, "native_rule_id": native,
                          "positive_lines": positives, "clean_lines": clean}
    return source, metadata, expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--integrated-commit", metavar="SHA")
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    if args.integrated_commit and not re.fullmatch(r"[0-9a-f]{40}", args.integrated_commit):
        parser.error("--integrated-commit requires a full Git commit SHA")
    with args.cli.open("rb") as binary:
        checksum = hashlib.file_digest(binary, "sha256").hexdigest()
    if not args.integrated_commit:
        assert checksum == CLI_SHA, checksum
    family = git(Path(__file__).resolve().parent, "show", f"{SMELL_COMMIT}:{SMELL_FAMILY}")
    assert digest(family) == SMELL_FAMILY_SHA
    raw, metadata, expected = pinned(args.upstream)
    authored = {path: {"sha256": digest(source),
                       "anchors": [{"line": number, "contract": line.partition("control: ")[2]}
                                   for number, line in enumerate(source.splitlines(), 1) if "control: " in line]}
                for path, source in AUTHORED.items()}
    for path, rules in INTEGRATED.items():
        anchors = {item["line"] for item in authored[path]["anchors"]}
        assert all(anchors >= set(lines) for lines in rules.values()), (path, rules)
    with tempfile.TemporaryDirectory(prefix="autoreview-deterministic-smells-") as directory:
        output = Path(directory)
        result = {"semgrep_pin": PIN, "detector_commit": args.integrated_commit or DETECTOR,
                  "cli_sha256": checksum, "scan_rule_ids": IDS,
                  "smell_source": {"commit": SMELL_COMMIT, "path": SMELL_FAMILY, "sha256": digest(family)},
                  "pins": metadata, "authored": authored, "expected_integrated_authored_hits": INTEGRATED,
                  "runs": {"raw": report(args.cli, output, "raw", raw, expected),
                           "authored": report(args.cli, output, "authored", AUTHORED,
                                              INTEGRATED if args.integrated_commit else ARCHIVED)}}
    if args.compare:
        assert json.loads(json.dumps(result)) == json.loads(args.compare.read_bytes()), "Receipt changed"
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
