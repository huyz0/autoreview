"""Verify the archived CLI against exact C# interop pins and typed call controls."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import AUTHORED, REGION as REGION_PATH, TLS as TLS_PATH


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DETECTOR = "feeafc82f4342e6e2a0e2f8ef70da1bc3dbc4bb2"
CLI_SHA = "6ccfda1ba2c493975b7fa61923dd2c7d50943698ea117bd04ad9169630e4a5b7"
REGION_STEM = "csharp/lang/correctness/regioninfo/regioninfo-interop"
TLS_STEM = "csharp/lang/correctness/sslcertificatetrust/sslcertificatetrust-handshake-no-trust"
REGION = "correctness-regioninfo-interop"
TLS = "correctness-sslcertificatetrust-handshake-no-trust"
IDS = (REGION, TLS)
RAW_EXPECTED = {}
AUTHORED_EXPECTED = {REGION_PATH: {REGION: [17]}, TLS_PATH: {TLS: [13]}}
EXPECTED_TYPED_ROLE_HITS = {REGION_PATH: {REGION: [17, 19, 27, 28, 83]}, TLS_PATH: {TLS: [13, 18, 24]}}
STREAM_WRITER_CANDIDATE = {REGION_PATH: {REGION: [17, 19, 27, 28]}, TLS_PATH: {TLS: [13]}}
STREAM_WRITER_RELATED = {19: [14, 18], 27: [24, 26], 28: [24, 26]}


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
    base = commit(root, f"Establish C# interop baseline for {phase}")
    for path, source in files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.encode() if isinstance(source, str) else source)
    head = commit(root, f"Stage {phase} interop fixtures")
    receipt = output / f"{phase}.json"
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--aspects", "correctness,maintainability", "--report-json", receipt],
        cwd=root, env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache"),
                           AUTOREVIEW_FIXTURE_RULE_IDS=",".join(IDS)),
        capture_output=True, timeout=45,
    )
    assert receipt.is_file(), run.stderr.decode(errors="replace")
    data = json.loads(receipt.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}, data["target"]
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode(errors="replace"))
    exact, other, related = {}, [], []
    for item in data["findings"]:
        rule = item["source"].get("ruleId")
        location = item["location"]
        path, line = location["path"], location["range"]["startLine"]
        if rule in IDS:
            exact.setdefault(path, {}).setdefault(rule, []).append(line)
            related.append({"rule": rule, "path": path, "line": line, "related": [
                {"path": point["path"], "line": point["range"]["startLine"]}
                for point in item.get("relatedLocations", [])]})
        else:
            other.append({"rule": rule, "path": path, "line": line})
    for rules in exact.values():
        for lines in rules.values():
            lines.sort()
    assert exact == expected, (phase, exact, expected)
    return {"base": base, "head": head, "analysis_coverage": coverage,
            "exact_native_hits": exact, "native_anchors": sorted(related, key=lambda e: (e["path"], e["line"])),
            "other_findings": sorted(other, key=lambda e: (e["path"], e["line"], e["rule"] or ""))}


def markers(raw, kind, rule):
    label = re.escape(rule.encode())
    suffix = rb":\s*" + label
    if kind == b"ok":
        suffix = rb"(?:" + suffix + rb")?"
    marker = re.compile(rb"^\s*//\s*" + kind + suffix + rb"\s*$")
    return [index + 2 for index, line in enumerate(raw.splitlines()) if marker.match(line)]


def bind_region(raw):
    return b"using System.IO;\nusing System.IO.Pipes;\n" + raw


def bind_tls(raw):
    lines = raw.splitlines(keepends=True)
    for line in (1, 6, 11, 16, 21, 26):
        assert b"string arg1" in lines[line]
        kind = b"X509Certificate2Collection" if line < 16 else b"X509Store"
        lines[line] = lines[line].replace(b"string arg1", kind + b" certCollection")
    return (b"using System.Net.Security;\nusing System.Security.Cryptography.X509Certificates;\n"
            + b"".join(lines).replace(b"sendTrustInHandshake=true", b"sendTrustInHandshake: true"))


def pinned_fixtures(upstream):
    metadata, raw_files, bound_files, expected = {}, {}, {}, {}
    for stem, rule, positives, clean, binder in (
        (REGION_STEM, REGION, [19], [21], bind_region),
        (TLS_STEM, TLS, [4, 9, 19, 24], [14, 29], bind_tls),
    ):
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        assert re.search(rb"\bid:\s*" + rule.encode() + rb"[ \t]*$", definition, re.MULTILINE)
        variants = ("", ".fixed") if rule == TLS else ("",)
        sources = []
        for variant in variants:
            pinned = stem + variant + ".cs"
            raw = git(upstream, "show", f"{PIN}:{pinned}")
            assert markers(raw, b"ruleid", rule) == positives
            assert markers(raw, b"ok", rule) == clean
            replay_path = "pins/" + Path(pinned).name
            raw_files[replay_path] = raw
            bound_files[replay_path] = bound = binder(raw)
            if not variant:
                expected[replay_path] = {rule: [line + 2 for line in positives]}
            else:
                assert all(b",false)" in raw.splitlines()[line - 1] for line in positives)
            sources.append({"fixture": pinned, "path": replay_path,
                            "raw_sha256": digest(raw), "bound_sha256": digest(bound),
                            "original_positive_markers": positives, "clean_markers": clean,
                            "bound_prefix_lines": 2, "fixed": bool(variant)})
        metadata[rule] = {"definition": stem + ".yaml", "definition_sha256": digest(definition),
                          "native_id": rule, "sources": sources}
    return metadata, raw_files, bound_files, expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--candidate-commit", metavar="SHA",
                        help="verify the StreamWriter changes with a test-built candidate CLI")
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    if args.candidate_commit and not re.fullmatch(r"[0-9a-f]{40}", args.candidate_commit):
        parser.error("--candidate-commit requires a full Git commit SHA")
    with args.cli.open("rb") as binary:
        checksum = hashlib.file_digest(binary, "sha256").hexdigest()
    if not args.candidate_commit:
        assert checksum == CLI_SHA, checksum
    pinned, raw, bound, bound_expected = pinned_fixtures(args.upstream)
    authored = {path: {
        "sha256": digest(source),
        "anchors": [{"line": number, "contract": line.partition("// control: ")[2]}
                    for number, line in enumerate(source.splitlines(), 1) if "// control: " in line],
    } for path, source in AUTHORED.items()}
    for path, rules in EXPECTED_TYPED_ROLE_HITS.items():
        anchors = {item["line"] for item in authored[path]["anchors"]}
        assert all(set(lines) <= anchors for lines in rules.values()), (path, rules)
    with tempfile.TemporaryDirectory(prefix="autoreview-dotnet-interop-") as directory:
        output = Path(directory)
        result = {"semgrep_pin": PIN, "detector_commit": args.candidate_commit or DETECTOR,
                  "cli_sha256": checksum,
                  "scan_rule_ids": IDS, "pins": pinned, "authored": authored,
                  "expected_bounded_typed_role_hits": EXPECTED_TYPED_ROLE_HITS,
                  "runs": {"raw": report(args.cli, output, "raw", raw, RAW_EXPECTED),
                           "bound": report(args.cli, output, "bound", bound, bound_expected),
                           "authored": report(args.cli, output, "authored", AUTHORED,
                                              STREAM_WRITER_CANDIDATE if args.candidate_commit
                                              else AUTHORED_EXPECTED)}}
        if args.candidate_commit:
            evidence = {item["line"]: item["related"] for item in result["runs"]["authored"]["native_anchors"]
                        if item["path"] == REGION_PATH and item["line"] in STREAM_WRITER_RELATED}
            assert evidence == {
                line: [{"path": REGION_PATH, "line": related} for related in locations]
                for line, locations in STREAM_WRITER_RELATED.items()
            }, evidence
    if args.compare:
        assert json.loads(json.dumps(result)) == json.loads(args.compare.read_bytes()), "Receipt changed"
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
