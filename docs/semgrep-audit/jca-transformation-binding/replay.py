"""Replay Java and Kotlin JCA transformation pins without application execution."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import AUTHORED, CONSTANT_BINDINGS, JAVA, JAVA_STATIC, KOTLIN, KOTLIN_CONSTANT, KOTLIN_SHADOW


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DETECTOR = "734771a886cc141dc84ccac5d4f0ee25d8a58fad"
CLI_SHA = "20d66ef59d95c131200976986149938207db5389d39d69b4114673f6fde78552"
JAVA_PIN = "java/lang/security/audit/crypto/"
KOTLIN_PIN = "kotlin/lang/security/"
DEFAULT = "java-cipher-default-aes-mode"
ECB = "java-cipher-ecb-mode"
SCAN_IDS = (DEFAULT, ECB, "java-cipher-rsa-no-padding")
PINS = {
    JAVA_PIN + "use-of-default-aes": {
        "extension": "java", "native": DEFAULT, "positive": [12, 15, 18, 32, 35, 38],
        "clean": [21, 24, 27, 41, 44, 47, 52, 55, 58, 61, 64, 67],
        "raw": [18, 38], "import": None, "bound": [18, 38],
    },
    JAVA_PIN + "use-of-aes-ecb": {
        "extension": "java", "native": ECB, "positive": [4, 9], "clean": [14], "raw": [],
        "import": b"import javax.crypto.Cipher;\n", "bound": [5, 10],
    },
    JAVA_PIN + "ecb-cipher": {
        "extension": "java", "native": ECB, "positive": [5], "clean": [11], "raw": [],
        "import": b"import javax.crypto.Cipher;\n", "bound": [6],
    },
    KOTLIN_PIN + "ecb-cipher": {
        "extension": "kt", "native": ECB, "positive": [5, 12], "clean": [19], "raw": [],
        "import": b"import javax.crypto.Cipher\n", "bound": [6, 13],
    },
}
ACTUAL = {JAVA: {DEFAULT: [16, 20, 24, 28], ECB: [32, 36]}, KOTLIN: {ECB: [11, 14, 17]}}
BOUNDED_CANDIDATE = {
    JAVA: {DEFAULT: [16, 20, 24, 28, 40, 45], ECB: [32, 36, 49, 53]},
    JAVA_STATIC: {ECB: [9]},
    KOTLIN: {ECB: [11, 14, 17, 20]},
    KOTLIN_SHADOW: {ECB: [6]},
}
CONSTANT_CANDIDATE = {
    JAVA: BOUNDED_CANDIDATE[JAVA],
    KOTLIN: BOUNDED_CANDIDATE[KOTLIN],
}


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


def report(cli, output, phase, files, expected):
    root = output / phase
    root.mkdir()
    git(root, "init", "-q")
    base = commit(root, f"Establish JCA replay baseline for {phase}")
    for path, source in files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.encode() if isinstance(source, str) else source)
    head = commit(root, f"Stage {phase} crypto API fixtures")
    receipt = output / f"{phase}.json"
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", receipt],
        cwd=root, env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache"),
                           AUTOREVIEW_FIXTURE_RULE_IDS=",".join(SCAN_IDS)),
        capture_output=True, timeout=45,
    )
    assert receipt.is_file(), run.stderr.decode(errors="replace")
    data = json.loads(receipt.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}, data["target"]
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode(errors="replace"))
    observed, other = {}, []
    for item in data["findings"]:
        rule = item["source"].get("ruleId")
        location = item["location"]
        path, line = location["path"], location["range"]["startLine"]
        if rule in SCAN_IDS:
            observed.setdefault(path, {}).setdefault(rule, []).append(line)
        else:
            other.append({"rule": rule, "path": path, "line": line})
    for rules in observed.values():
        for lines in rules.values():
            lines.sort()
    assert observed == expected, (phase, observed, expected)
    return {"base": base, "head": head, "analysis_coverage": coverage, "exact_hits": observed,
            "other_findings": sorted(other, key=lambda item: (item["path"], item["line"], item["rule"] or ""))}


def pinned_fixtures(upstream):
    files = {"raw": {}, "bound": {}}
    expected = {"raw": {}, "bound": {}}
    metadata = {}
    for stem, pin in PINS.items():
        upstream_id = stem.rsplit("/", 1)[1]
        filename = stem + "." + pin["extension"]
        raw = git(upstream, "show", f"{PIN}:{filename}")
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        assert re.search(rb"\bid:\s*" + upstream_id.encode() + rb"[ \t]*$", definition, re.MULTILINE)
        marks = {}
        for kind, label in (("positive", b"ruleid"), ("clean", b"ok")):
            marker = label + b": " + upstream_id.encode()
            marks[kind] = [index + 2 for index, line in enumerate(raw.splitlines()) if marker in line]
            assert marks[kind] == pin[kind], (stem, kind, marks[kind])
        path = f"pins/{filename}"
        for phase in files:
            files[phase][path] = (pin["import"] or b"") + raw if phase == "bound" else raw
            if pin[phase]:
                expected[phase][path] = {pin["native"]: pin[phase]}
        metadata[stem] = {"upstream_rule_id": upstream_id, "definition": stem + ".yaml",
                          "fixture": filename, "replay_path": path, "native_id": pin["native"],
                          "definition_sha256": digest(definition), "raw_sha256": digest(raw),
                          "bound_sha256": digest(files["bound"][path]),
                          "bound_prefix_lines": 1 if pin["import"] else 0,
                          "positive_lines": marks["positive"], "clean_lines": marks["clean"]}
    return files, expected, metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    candidate = parser.add_mutually_exclusive_group()
    candidate.add_argument("--candidate-commit", metavar="SHA",
                           help="verify the constant resolver with a test-built candidate CLI")
    candidate.add_argument("--check-constant-controls", action="store_true",
                           help="replay the supplemental controls against the archived CLI")
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    if args.candidate_commit and not re.fullmatch(r"[0-9a-f]{40}", args.candidate_commit):
        parser.error("--candidate-commit requires a full Git commit SHA")
    with args.cli.open("rb") as binary:
        checksum = hashlib.file_digest(binary, "sha256").hexdigest()
    if not args.candidate_commit:
        assert checksum == CLI_SHA, checksum
    files, expected, pins = pinned_fixtures(args.upstream)
    authored = {path: {
        "sha256": digest(source),
        "anchors": [{"line": number, "contract": line.partition("// control: ")[2]}
                    for number, line in enumerate(source.splitlines(), 1) if "// control: " in line],
    } for path, source in AUTHORED.items()}
    for path, rules in BOUNDED_CANDIDATE.items():
        anchors = {item["line"] for item in authored[path]["anchors"]}
        assert all(set(lines) <= anchors for lines in rules.values()), (path, rules)
    with tempfile.TemporaryDirectory(prefix="autoreview-jca-transformations-") as directory:
        output = Path(directory)
        result = {"semgrep_pin": PIN, "detector_commit": args.candidate_commit or DETECTOR,
                  "cli_sha256": checksum,
                  "scan_rule_ids": SCAN_IDS, "pins": pins, "authored": authored,
                  "expected_bounded_candidate": BOUNDED_CANDIDATE,
                  "runs": {"raw": report(args.cli, output, "raw", files["raw"], expected["raw"]),
                           "bound": report(args.cli, output, "bound", files["bound"], expected["bound"]),
                           "authored": report(args.cli, output, "authored", AUTHORED,
                                              CONSTANT_CANDIDATE if args.candidate_commit else ACTUAL)}}
        if args.candidate_commit or args.check_constant_controls:
            controls_expected = {KOTLIN_CONSTANT: {ECB: [9]}} if args.candidate_commit else {}
            result["constant_control_source_sha256"] = {path: digest(source)
                                                        for path, source in CONSTANT_BINDINGS.items()}
            result["runs"]["constant_controls"] = report(
                args.cli, output, "constant_controls", CONSTANT_BINDINGS, controls_expected,
            )
    if args.compare:
        assert json.loads(json.dumps(result)) == json.loads(args.compare.read_bytes()), "Receipt changed"
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
