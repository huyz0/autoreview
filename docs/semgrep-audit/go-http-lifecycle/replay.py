"""Replay five pinned Go HTTP lifecycle definitions using exact static rule IDs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from controls import CONTROLS

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DECODE = "go-http-request-decompression-unbounded"
CONSTRUCT = "go-http-request-constructed-with-cleartext-url"
TRANSFER = "go-http-client-cleartext-request"
RULES = DECODE, CONSTRUCT, TRANSFER
PACK = "problem-based-packs/insecure-transport/go-stdlib"
PINS = (
    (PACK, "http-request", "http-request", (TRANSFER, CONSTRUCT), True),
    (PACK, "http-customized-request", "http-customized-request", (TRANSFER, CONSTRUCT), True),
    ("go/lang/security", "decompression_bomb", "potential-dos-via-decompression-bomb", (DECODE,), False),
    ("go/lang/security", "shared-url-struct-mutation", "shared-url-struct-mutation", (), False),
    ("go/lang/security/audit/net", "dynamic-httptrace-clienttrace", "dynamic-httptrace-clienttrace", (), False),
)
EXPECTED = {
    "raw": {},
    "normalized": {
        "pins/http-customized-request/http-customized-request.go": {CONSTRUCT: [7]},
        "pins/http-request/http-request.go": {TRANSFER: [7, 9, 11, 13]},
    },
    "controls": {
        "decoder/handlers.go": {DECODE: [84, 93]},
        "transport/requests.go": {TRANSFER: [9, 14], CONSTRUCT: [30, 38, 46]},
    },
}
PINNED_LOAD_LIMITATIONS = {"pins/decompression_bomb", "pins/dynamic-httptrace-clienttrace",
                           "pins/http-customized-request", "pins/http-request"}
SHARED_URL_FIXTURE = "pins/shared-url-struct-mutation/shared-url-struct-mutation.go"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def git(repo, *arguments):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *arguments],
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


def anchors(raw, rule, kind):
    expression = re.compile(r"//\s*" + kind + r":\s*" + re.escape(rule) + r"\s*$")
    return [no + 1 for no, line in enumerate(raw.splitlines(), 1) if expression.search(line)]


def upstream_files(repo, upstream, normalized):
    details = []
    for folder, stem, rule, native, bind in PINS:
        definition = f"{folder}/{stem}.yaml"
        fixture = f"{folder}/{stem}.go"
        yaml = git(upstream, "show", f"{PIN}:{definition}")
        raw = git(upstream, "show", f"{PIN}:{fixture}")
        assert f"id: {rule}".encode() in yaml, definition
        prefix = b'package pinned\n\nimport "net/http"\n\n' if normalized and bind else b""
        replay = prefix + raw
        location = f"pins/{stem}/{stem}.go"
        write(repo, location, replay)
        details.append({
            "upstream_definition": definition,
            "upstream_fixture": fixture,
            "upstream_rule_id": rule,
            "native_rule_ids": native,
            "definition_sha256": digest(yaml),
            "raw_sha256": digest(raw),
            "replay_path": location,
            "replay_sha256": digest(replay),
            "prepended_lines": prefix.count(b"\n"),
            "positive_anchors": anchors(raw.decode(), rule, "ruleid"),
            "clean_anchors": anchors(raw.decode(), rule, "ok"),
        })
    return details


def review(cli, repo, output, base, case):
    head = commit(repo, case)
    report = output / "report.json"
    report.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--aspects", "security", "--static-only", "--report-json", report],
        cwd=repo,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(RULES),
                 XDG_CACHE_HOME=str(output / "cache")),
        capture_output=True,
    )
    assert report.is_file(), run.stderr.decode(errors="replace")
    result = json.loads(report.read_bytes())
    assert result["target"]["commits"]["head"] == head
    coverage = result.get("analysisCoverage", [])
    if case == "controls":
        assert not coverage, coverage
    else:
        assert len(coverage) == 5, coverage
        assert all(item["analyzer"] == "call-sequence"
                   and item["rule"] == "go-project-error-result-unobserved"
                   for item in coverage), coverage
        assert {item["path"] for item in coverage
                if item["reason"] == "go_error_package_load_incomplete"} == PINNED_LOAD_LIMITATIONS
        assert [(item["path"], item["line"]) for item in coverage
                if item["reason"] == "verified_source_unmodeled"] == [(SHARED_URL_FIXTURE, 8)]
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode())
    hits = {}
    incidental = []
    for finding in result["findings"]:
        rule = finding["source"].get("ruleId")
        site = finding["location"]
        if rule not in RULES:
            assert rule == "go-http-server-without-timeouts", finding
            assert site["path"] == SHARED_URL_FIXTURE, finding
            assert site["range"]["startLine"] == 117, finding
            incidental.append({"rule": rule, "path": site["path"], "line": 117})
            continue
        hits.setdefault(site["path"], {}).setdefault(rule, []).append(site["range"]["startLine"])
    assert len(incidental) == (0 if case == "controls" else 1), incidental
    return {"case": case, "fixture_commit": head, "analysis_coverage": coverage,
            "incidental_findings": incidental,
            "exact_native_hits": {
                path: {rule: sorted(lines) for rule, lines in rules.items()}
                for path, rules in hits.items()
            }}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("detector_commit")
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--candidate-decompression", action="store_true",
                        help="expect narrow decoder error-guard, buffer and alias coverage")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-go-http-lifecycle-") as directory:
        output = Path(directory)
        cases = []
        pins = {}
        controls = {}
        expectations = EXPECTED
        if args.candidate_decompression:
            expectations = {
                **EXPECTED,
                "controls": {**EXPECTED["controls"],
                             "decoder/handlers.go": {DECODE: [17, 45, 55, 65, 75, 84, 93]}},
            }
        for case, expected in expectations.items():
            repo = output / case
            repo.mkdir()
            git(repo, "init", "-q")
            base = commit(repo, "Empty fixture base")
            write(repo, "go.mod", b"module example.invalid/http-lifecycle\n\ngo 1.24\n")
            if case == "controls":
                for path, raw in CONTROLS.items():
                    data = raw.encode()
                    write(repo, path, data)
                    controls[path] = digest(data)
            else:
                pins[case] = upstream_files(repo, args.upstream, normalized=case == "normalized")
            result = review(args.cli, repo, output, base, case)
            assert result["exact_native_hits"] == expected, (result, expected)
            cases.append(result)
    receipt = json.dumps({"semgrep_pin": PIN, "detector_commit": args.detector_commit,
                          "cli_sha256": digest(args.cli.read_bytes()), "pins": pins,
                          "control_sha256": controls,
                          "candidate_decompression": args.candidate_decompression, "cases": cases}, indent=2) + "\n"
    if args.receipt:
        args.receipt.write_text(receipt)
    else:
        print(receipt, end="")


if __name__ == "__main__":
    main()
