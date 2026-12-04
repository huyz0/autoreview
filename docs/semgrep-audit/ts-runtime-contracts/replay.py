"""Replay four cross-language Node and TypeScript API contracts."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from controls import CONTROLS, TSCONFIG

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ZLIB = "javascript-zlib-large-callback-loop"
JS_STRING = "javascript-discarded-string-transformation"
TS_STRING = "typescript-discarded-string-transformation"
LOOP_DIRECTION = "typescript-for-counter-wrong-direction"
RULES = ZLIB, JS_STRING, TS_STRING, LOOP_DIRECTION
PINS = (
    ("javascript/lang/best-practice", "zlib-async-loop", "js", ZLIB),
    ("javascript/lang/best-practice", "lazy-load-module", "js", None),
    ("javascript/lang/correctness", "no-replaceall", "js", None),
    ("typescript/lang/best-practice", "moment-deprecated", "tsx", None),
)
EXPECTED = {
    "pinned": {"pinned/zlib-async-loop.js": {ZLIB: [7]}},
    "typescript": {"typescript/zlib-async-loop.ts": {ZLIB: [7]}},
    "controls": {
        "compression.ts": {ZLIB: [7, 60], LOOP_DIRECTION: [65]},
        "current/labels.ts": {TS_STRING: [6]},
        "legacy/labels.ts": {TS_STRING: [6]},
        "polyfilled/labels.ts": {TS_STRING: [7]},
    },
}


def digest(source):
    return hashlib.sha256(source).hexdigest()


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def write(repo, path, data):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def commit(repo, label):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", label)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def markers(raw, rule_id, kind):
    annotation = re.compile(r"//\s*" + kind + r":\s*" + re.escape(rule_id) + r"\s*$")
    return [no + 1 for no, line in enumerate(raw.splitlines(), 1) if annotation.search(line)]


def pin_fixtures(repo, upstream, typed):
    details = []
    for path, rule, extension, mapped in PINS:
        definition = f"{path}/{rule}.yaml"
        fixture = f"{path}/{rule}.{extension}"
        metadata = git(upstream, "show", f"{PIN}:{definition}")
        raw = git(upstream, "show", f"{PIN}:{fixture}")
        assert f"id: {rule}".encode() in metadata, definition
        name = f"{rule}.{'ts' if typed and extension == 'js' else extension}"
        location = f"{'typescript' if typed else 'pinned'}/{name}"
        write(repo, location, raw)
        details.append({
            "upstream_definition": definition,
            "upstream_fixture": fixture,
            "upstream_rule_id": rule,
            "native_rule_id": mapped,
            "fixture_path": location,
            "definition_sha256": digest(metadata),
            "fixture_sha256": digest(raw),
            "positive_anchors": markers(raw.decode(), rule, "ruleid"),
            "clean_anchors": markers(raw.decode(), rule, "ok"),
        })
    return details


def scan(cli, repo, output, base, case):
    head = commit(repo, case)
    report = output / "report.json"
    report.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--aspects", "performance,correctness,maintainability", "--static-only",
         "--report-json", report],
        cwd=repo,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(RULES),
                 XDG_CACHE_HOME=str(output / "cache")),
        capture_output=True,
    )
    assert report.is_file(), run.stderr.decode(errors="replace")
    result = json.loads(report.read_bytes())
    assert result["target"]["commits"]["head"] == head
    coverage = result.get("analysisCoverage", [])
    assert not coverage and run.returncode == 0, (coverage, run.returncode, run.stderr.decode())
    actual = {}
    for finding in result["findings"]:
        native = finding["source"].get("ruleId")
        assert native in RULES, finding
        site = finding["location"]
        actual.setdefault(site["path"], {}).setdefault(native, []).append(site["range"]["startLine"])
    return {"case": case, "fixture_commit": head, "analysis_coverage": coverage,
            "exact_native_hits": {
                path: {rule: sorted(lines) for rule, lines in rules.items()}
                for path, rules in actual.items()
            }}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("detector_commit")
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--candidate-zlib", action="store_true",
                        help="expect the three proposed exact zlib expansion anchors")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-ts-runtime-") as temp:
        output = Path(temp)
        cases = []
        pins = {}
        controls = {}
        expectations = EXPECTED
        if args.candidate_zlib:
            expectations = {
                **EXPECTED,
                "controls": {**EXPECTED["controls"], "compression.ts": {
                    ZLIB: [7, 13, 20, 26, 60], LOOP_DIRECTION: [65],
                }},
            }
        for case, expected in expectations.items():
            repo = output / case
            repo.mkdir()
            git(repo, "init", "-q")
            base = commit(repo, "Empty fixture base")
            write(repo, "tsconfig.json", TSCONFIG.encode())
            if case == "controls":
                for path, raw in CONTROLS.items():
                    data = raw.encode()
                    write(repo, path, data)
                    controls[path] = digest(data)
            else:
                pins[case] = pin_fixtures(repo, args.upstream, typed=case == "typescript")
            result = scan(args.cli, repo, output, base, case)
            assert result["exact_native_hits"] == expected, (result, expected)
            cases.append(result)
    output = json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": args.detector_commit,
        "cli_sha256": digest(args.cli.read_bytes()),
        "pinned_fixtures": pins,
        "control_sha256": controls,
        "candidate_zlib": args.candidate_zlib,
        "cases": cases,
    }, indent=2) + "\n"
    if args.receipt:
        args.receipt.write_text(output)
    else:
        print(output, end="")


if __name__ == "__main__":
    main()
