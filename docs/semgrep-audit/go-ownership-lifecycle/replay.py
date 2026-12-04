"""Replay exact Go ownership controls with the archived static AutoReview CLI."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import MODULES


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DETECTOR = "76d02c6b687af9d86355f464978c8b7f3fc35bd3"
CLI_HASH = "eefcd37ce54a863b802dee6ad3376caefd7274d40ffad7beca6dd2d0605c54d2"
PINS = {
    "hidden-goroutine": ("go/lang/best-practice/hidden-goroutine", [5], [12, 20]),
    "shared-url-struct-mutation": ("go/lang/security/shared-url-struct-mutation",
                                   [25], [44, 88, 102, 104, 108]),
}
ADJACENT = (
    "go-context-cancel-on-all-paths",
    "go-http-handler-discards-request-context",
    "go-http-server-without-timeouts",
    "go-stored-loop-closure-captures-reused-variable",
)
GOROUTINE_RULE = "go-goroutine-blocked-on-local-channel"
SHARED_URL_RULE = "go-http-handler-mutates-shared-url"
CANDIDATE_EXPECTED = {
    GOROUTINE_RULE: {
        "pinned": [],
        "authored": [("background/sample.go", 14), ("background/sample.go", 21)],
    },
    SHARED_URL_RULE: {
        "pinned": [],
        "authored": [("direct-server/sample.go", 38)],
    },
}


def sha256(source):
    return hashlib.sha256(source.encode() if isinstance(source, str) else source).hexdigest()


def git(root, *args):
    return subprocess.run(
        ["git", "-C", root, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        env=dict(os.environ, GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
                 GIT_COMMITTER_DATE="2026-01-01T00:00:00Z"),
        check=True, capture_output=True, timeout=20,
    ).stdout


def commit(root, message):
    git(root, "add", "--all")
    git(root, "commit", "--allow-empty", "-qm", message)
    return git(root, "rev-parse", "HEAD").decode().strip()


def put(root, path, content):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content.encode() if isinstance(content, str) else content)


def manifest(name):
    return f"module example.invalid/go-ownership/{name}\n\ngo 1.23.0\n"


def marks(raw, label, rule):
    expression = re.compile(rb"//\s*" + label.encode() + rb":\s*" + rule.encode() + rb"\s*$")
    return [line for line, value in enumerate(raw.splitlines(), 1) if expression.search(value)]


def pinned(root, upstream):
    evidence = {}
    for rule, (stem, positive, clean) in PINS.items():
        fixture = stem + ".go"
        definition = stem + ".yaml"
        fixture_bytes = git(upstream, "show", f"{PIN}:{fixture}")
        definition_bytes = git(upstream, "show", f"{PIN}:{definition}")
        assert re.search(rb"\bid:\s*" + rule.encode() + rb"[ \t]*$", definition_bytes, re.MULTILINE)
        positive_actual = marks(fixture_bytes, "ruleid", rule)
        clean_actual = marks(fixture_bytes, "ok", rule)
        assert (positive_actual, clean_actual) == (positive, clean), (rule, positive_actual, clean_actual)
        path = f"{rule}/sample.go"
        put(root, path, fixture_bytes)
        evidence[rule] = {"upstream_fixture": fixture, "upstream_definition": definition,
                          "fixture_sha256": sha256(fixture_bytes),
                          "definition_sha256": sha256(definition_bytes), "replay_path": path,
                          "positive_markers": positive, "clean_markers": clean,
                          "positive_statement_lines": [line + 1 for line in positive],
                          "clean_statement_lines": [line + 1 for line in clean],
                          "mapped_native_rule_ids": []}
    return evidence


def authored(root):
    controls = {}
    for name, source in MODULES.items():
        path = f"{name}/sample.go"
        subprocess.run(["gofmt"], input=source.encode(), capture_output=True, check=True, timeout=10)
        put(root, path, source)
        controls[path] = {
            "sha256": sha256(source),
            "anchors": [{"line": line, "contract": value.partition("// control: ")[2]}
                        for line, value in enumerate(source.splitlines(), 1)
                        if "// control: " in value],
        }
    return controls


def report(cli, root, output, base, head, selected):
    report_path = output / "report.json"
    report_path.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(output / "cache"),
               AUTOREVIEW_FIXTURE_RULE_IDS=",".join(selected))
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report_path],
        cwd=root, env=env, capture_output=True, timeout=90,
    )
    assert report_path.is_file(), run.stderr.decode(errors="replace")
    result = json.loads(report_path.read_bytes())
    assert result["target"]["commits"] == {"base": base, "head": head}, result["target"]
    coverage = result.get("analysisCoverage", [])
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr)
    findings = []
    for finding in result["findings"]:
        source = finding["source"]
        site = finding["location"]
        findings.append({"rule": source.get("ruleId") or "unmapped", "tool": source["tool"],
                         "path": site["path"], "line": site["range"]["startLine"]})
    return {"base": base, "head": head, "analysis_coverage": coverage,
            "findings": sorted(findings, key=lambda item: (item["path"], item["line"], item["rule"])),
            "finding_counts": Counter(item["rule"] for item in findings)}


def module_repo(output, name, modules):
    root = output / name
    root.mkdir()
    git(root, "init", "-q")
    for module in modules:
        put(root, f"{module}/go.mod", manifest(module))
    return root, commit(root, "Declare independent Go fixture modules")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--candidate", metavar="DETECTOR_COMMIT",
                        help="verify exact native candidate findings with a test-built CLI")
    parser.add_argument("--candidate-rule", choices=CANDIDATE_EXPECTED, default=GOROUTINE_RULE)
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        checksum = hashlib.file_digest(binary, "sha256").hexdigest()
    if args.candidate:
        assert re.fullmatch("[0-9a-f]{40}", args.candidate), args.candidate
    else:
        assert checksum == CLI_HASH, checksum
    selected = (args.candidate_rule,) if args.candidate else ADJACENT
    with tempfile.TemporaryDirectory(prefix="go-ownership-replay-") as directory:
        output = Path(directory)
        raw, raw_base = module_repo(output, "pinned", PINS)
        pins = pinned(raw, args.upstream)
        raw_head = commit(raw, "Stage the unmodified Semgrep fixture bytes")
        authored_repo, authored_base = module_repo(output, "authored", MODULES)
        controls = authored(authored_repo)
        authored_head = commit(authored_repo, "Stage Go ownership and lifetime controls")
        result = {
            "semgrep_pin": PIN, "detector_commit": args.candidate or DETECTOR, "cli_sha256": checksum,
            "compared_adjacent_rule_ids": ADJACENT, "pinned": pins, "controls": controls,
            "runs": {"pinned": report(args.cli, raw, output, raw_base, raw_head, selected),
                     "authored": report(args.cli, authored_repo, output, authored_base,
                                        authored_head, selected)},
        }
    if args.candidate:
        result["candidate_rule_id"] = args.candidate_rule
        result["compared_adjacent_rule_ids"] = []
        result["candidate_assertions"] = {}
        for run, expected in CANDIDATE_EXPECTED[args.candidate_rule].items():
            seen = [(hit["path"], hit["line"]) for hit in result["runs"][run]["findings"]
                    if hit["rule"] == args.candidate_rule]
            assert seen == expected, (run, args.candidate_rule, seen, expected)
            result["candidate_assertions"][run] = seen
    if args.compare:
        assert json.loads(json.dumps(result)) == json.loads(args.compare.read_bytes()), "Receipt changed"
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
