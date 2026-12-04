#!/usr/bin/env python3
"""Replay the secure Bicep parameter mapping against the archived static CLI."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ARCHIVED_CHECKPOINT = "3d4318cdbb33d37b2dfc8f23873d6dde050c5e8f"
CLI_SHA = "cf3124b819b18c6a6981ddb037c2bb7f3ba26d45e8191049fd509d80a0bed9f0"
ID = "secure-parameter-for-secrets"
PROPOSED = "bicep-secure-parameter-for-secrets"
CALIBRATION = "c-string-literal-address-comparison"
EXPECTED = {
    "controls/direct.bicep": [2, 5, 8],
    "controls/local-types.bicep": [14],
    "pinned/secure-parameter-for-secrets.bicep": [9, 12],
}
UPSTREAM_DIR = "generic/bicep/security"
AST_GREP = Path("/workspace/audit-runtime/test-tools/node_modules/@ast-grep/cli-linux-x64-gnu/ast-grep")
GENERIC_IDS = {
    "duplicate-code-block",
    "duplicate-code-block-cross-file",
    "duplicate-code-block-normalized",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def git(repo, *args):
    return subprocess.check_output(["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0",
                                    "-C", repo, *args], timeout=8)


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "-c", "user.name=Fixture Replay", "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def stage(repo, upstream):
    blobs = {suffix: git(upstream, "show", f"{PIN}:{UPSTREAM_DIR}/{ID}.{suffix}")
             for suffix in ("yaml", "bicep")}
    assert [i + 2 for i, line in enumerate(blobs["bicep"].splitlines())
            if f"// ruleid: {ID}".encode() in line] == [9, 12]
    name = Path("pinned") / f"{ID}.bicep"
    (repo / name).parent.mkdir()
    (repo / name).write_bytes(blobs["bicep"])
    shutil.copytree(Path(__file__).with_name("controls"), repo / "controls")
    return {"definition": f"{UPSTREAM_DIR}/{ID}.yaml",
            "fixture": f"{UPSTREAM_DIR}/{ID}.bicep", "marked_positive_lines": [9, 12],
            "sha256": {suffix: digest(data) for suffix, data in blobs.items()}}


def parser_probe(ast_grep):
    if not ast_grep.is_file():
        return {"ast_grep": "absent"}
    version = subprocess.check_output([ast_grep, "--version"], timeout=8).decode().strip()
    parsed = subprocess.run([ast_grep, "run", "--lang", "bicep", "--pattern", "param $NAME string",
                             "--stdin"], input=b"param examplePassword string\n",
                            capture_output=True, timeout=8)
    diagnostic = parsed.stderr.decode()
    assert parsed.returncode == 2 and "bicep is not supported" in diagnostic
    return {"ast_grep": version, "exit": parsed.returncode, "diagnostic": diagnostic.splitlines()[0]}


def replay(cli, repo, temp, base, head, selector, expected):
    report_path = temp / "report.json"
    report_path.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(temp / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selector:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = selector
    cmd = [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
           "--static-only", "--report-json", report_path]
    result = subprocess.run(cmd, cwd=repo, env=env, capture_output=True, timeout=30)
    assert result.returncode in (0, 1) and report_path.is_file(), (selector, result.stderr.decode())
    report = json.loads(report_path.read_text())
    assert report["target"]["commits"] == {"base": base, "head": head}
    assert not report.get("analysisCoverage"), report.get("analysisCoverage")
    findings = {}
    for finding in report["findings"]:
        rule = finding["source"]["ruleId"]
        loc = finding["location"]
        findings.setdefault(rule, {}).setdefault(loc["path"], []).append(loc["range"]["startLine"])
        assert not loc["path"].endswith(".bicep") or rule in GENERIC_IDS | {PROPOSED}, (rule, loc)
    assert ID not in findings and findings.get(PROPOSED, {}) == expected, findings
    assert findings.get(CALIBRATION) == {"controls/calibration.c": [2]}, findings
    return {"selector": selector, "base": base, "head": head, "status": result.returncode,
            "findings": findings, "bicep_semantic_findings": findings.get(PROPOSED, {}),
            "coverage_skips": []}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--ast-grep", type=Path, default=AST_GREP)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--candidate-commit")
    parser.add_argument("--candidate-sha")
    args = parser.parse_args()
    os.environ.update(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="maintenance.auto",
                      GIT_CONFIG_VALUE_0="false", GIT_CONFIG_KEY_1="gc.auto",
                      GIT_CONFIG_VALUE_1="0")
    cli = args.cli.resolve(strict=True)
    with cli.open("rb") as binary:
        cli_sha = hashlib.file_digest(binary, "sha256").hexdigest()
    assert cli_sha == (args.candidate_sha or CLI_SHA)
    if args.candidate_sha:
        assert re.fullmatch(r"[0-9a-f]{40}", args.candidate_commit or "")
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    if args.ast_grep.is_file():
        os.environ["PATH"] = str(args.ast_grep.parent.resolve()) + os.pathsep + os.environ["PATH"]
    availability = {name: bool(shutil.which(name)) for name in ("bicep", "az", "dotnet", "semgrep")}
    with tempfile.TemporaryDirectory(prefix="bicep-secure-parameter-") as directory:
        temp = Path(directory)
        repo = temp / "fixture"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Initial empty fixture")
        pin = stage(repo, args.upstream)
        head = commit(repo, "Add Bicep controls and C calibration")
        expected = EXPECTED if args.candidate_sha else {}
        runs = [replay(cli, repo, temp, base, head, selector, expected)
                for selector in (None, ",".join((ID, PROPOSED, CALIBRATION)))]
    receipt = {"semgrep_pin": PIN, "pin": pin, "archived_cli_commit": ARCHIVED_CHECKPOINT,
               "cli_sha256": cli_sha, "candidate_commit": args.candidate_commit,
               "external_tools_in_path": availability,
               "ast_grep_probe": parser_probe(args.ast_grep), "static": runs}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
