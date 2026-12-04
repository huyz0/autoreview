#!/usr/bin/env python3
"""Replay the pinned OpenAPI operation-policy rules as static review."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ARCHIVED_SOURCE = "f3aaca50971b76ea01b8c642a1abfe4b6e5781c8"
ARCHIVED_BINARY = "716eecc657bb90a7e16704929c4ddd76398541c19b995d003342cd12b491593c"
AST_GREP = Path("/workspace/audit-runtime/test-tools/node_modules/@ast-grep/cli-linux-x64-gnu")
AUTH = "use-of-basic-authentication"
ACTIONS = "openai-consequential-action-false"
QUERY = "api-key-in-query-parameter"
NATIVE_AUTH = "openapi-basic-authentication-in-use"
NATIVE_ACTIONS = "openai-actions-confirmation-required"
NATIVE_QUERY = "openapi-query-api-key"
ARCHIVED_COMPATIBILITY = "openapi-backward-compatibility"
STAGED_PINS = {
    AUTH: "contracts/selected/use-of-basic-authentication.test.yaml",
    ACTIONS: "actions/openai-consequential-action-false.test.yaml",
    QUERY: "contracts/calibration/api-key-in-query-parameter.test.yaml",
}
MARKERS = {AUTH: ([30], [34]), ACTIONS: ([16, 23, 30, 37], [9]), QUERY: ([29], [34])}
CONTROLS = {
    "auth-policy.yaml": "contracts/selected/auth-policy.yaml",
    "other-schemes.yaml": "contracts/selected/other-schemes.yaml",
    "actions-policy.yaml": "actions/actions-policy.yaml",
    "other-consumer.json": "contracts/unselected/other-consumer.json",
    "not-openapi.yaml": "actions/not-openapi.yaml",
}
POLICY = {
    "openApiBasicAuthenticationDenied": ["contracts/selected/**"],
    "openAiActionsConfirmation": [{
        "paths": ["actions/**"],
        "operationIds": [
            "closeTicket", "amendTicket", "archiveTicket", "exportPrivateRecords",
            "invalidFlag", "pathLevelFlag",
            "deleteEmailById", "createEmail", "updateEmail", "partialUpdateEmail",
        ],
    }],
}
SELECTOR = ",".join((AUTH, ACTIONS, QUERY, NATIVE_AUTH, NATIVE_ACTIONS, NATIVE_QUERY,
                     ARCHIVED_COMPATIBILITY))
CANDIDATE = {
    NATIVE_AUTH: {
        CONTROLS["auth-policy.yaml"]: {12: 56, 16: 56, 23: 56},
        STAGED_PINS[AUTH]: {12: 31},
    },
    NATIVE_ACTIONS: {
        CONTROLS["actions-policy.yaml"]: {11: 10, 31: 32},
        STAGED_PINS[ACTIONS]: {18: 17, 25: 24, 32: 31, 39: 38},
    },
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args], timeout=8)


def commit(repo, text):
    git(repo, "add", "--all")
    git(repo, "-c", "user.name=Fixture Replay", "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-qm", text, "--allow-empty")
    return git(repo, "rev-parse", "HEAD").decode().strip()


def write(repo, name, data):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def marked(raw, rule, marker):
    text = f"# {marker}: {rule}".encode()
    return [i + 2 for i, line in enumerate(raw.splitlines()) if text in line]


def stage(repo, upstream):
    receipts = {}
    for rule, destination in STAGED_PINS.items():
        source = f"yaml/openapi/security/{rule}"
        definition = git(upstream, "show", f"{PIN}:{source}.yaml")
        raw = git(upstream, "show", f"{PIN}:{source}.test.yaml")
        positive, clean = MARKERS[rule]
        assert (marked(raw, rule, "ruleid"), marked(raw, rule, "ok")) == MARKERS[rule]
        write(repo, destination, raw)
        receipts[rule] = {"path": source + ".yaml", "fixture": source + ".test.yaml",
                          "definition_sha256": sha(definition), "fixture_sha256": sha(raw),
                          "positive_marker_targets": positive, "clean_marker_targets": clean}
    for name, destination in CONTROLS.items():
        write(repo, destination, (Path(__file__).with_name("controls") / name).read_bytes())
    return receipts


def policy(repo, enabled):
    config = {"artifactChecks": POLICY if enabled else {}}
    write(repo, ".autoreview/config.yaml", (json.dumps(config) + "\n").encode())


def review(cli, repo, target, base, head, enabled, selector, candidate):
    target.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(target.parent / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selector:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = selector
    command = [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
               "--static-only", "--report-json", target]
    result = subprocess.run(command, cwd=repo, env=env, capture_output=True, timeout=30)
    assert result.returncode in (0, 1) and target.is_file(), result.stderr.decode()
    report = json.loads(target.read_text())
    assert report["target"]["commits"] == {"base": base, "head": head}
    assert not report.get("analysisCoverage"), report.get("analysisCoverage")
    findings = {}
    related = {}
    for finding in report["findings"]:
        loc = finding["location"]
        rule = finding["source"]["ruleId"]
        findings.setdefault(rule, {}).setdefault(loc["path"], []).append(loc["range"]["startLine"])
        if rule in (NATIVE_AUTH, NATIVE_ACTIONS):
            related.setdefault(rule, []).append({
                "path": loc["path"], "line": loc["range"]["startLine"],
                "locations": [(entry["path"], entry["range"]["startLine"])
                              for entry in finding.get("relatedLocations", [])],
            })
    assert findings.get(NATIVE_QUERY) == {STAGED_PINS[QUERY]: [31]}, findings
    assert not {AUTH, ACTIONS, ARCHIVED_COMPATIBILITY}.intersection(findings), findings
    if not candidate or not enabled:
        assert not {NATIVE_AUTH, NATIVE_ACTIONS}.intersection(findings), findings
    else:
        for rule, expected in CANDIDATE.items():
            actual = findings.get(rule, {})
            assert {file: sorted(lines) for file, lines in actual.items()} == {
                file: sorted(anchors) for file, anchors in expected.items()
            }, (rule, actual)
            for finding in related[rule]:
                file, anchor = finding["path"], finding["line"]
                assert (file, expected[file][anchor]) in finding["locations"], (rule, finding)
    return {"policy_enabled": enabled, "selector": selector, "base": base, "head": head,
            "findings": findings, "related": related, "coverage_skips": []}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--candidate-sha256", help="Require exact policy findings from a newer binary")
    parser.add_argument("--candidate-commit")
    parser.add_argument("--ast-grep-dir", default=AST_GREP, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    os.environ.update(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="maintenance.auto",
                      GIT_CONFIG_VALUE_0="false", GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    if args.ast_grep_dir.is_dir():
        os.environ["PATH"] = str(args.ast_grep_dir.resolve()) + os.pathsep + os.environ["PATH"]
    cli = args.cli.resolve(strict=True)
    with cli.open("rb") as binary:
        cli_sha = hashlib.file_digest(binary, "sha256").hexdigest()
    candidate = args.candidate_sha256 is not None
    assert cli_sha == (args.candidate_sha256 or ARCHIVED_BINARY)
    if args.candidate_commit:
        assert candidate and len(args.candidate_commit) == 40
        int(args.candidate_commit, 16)
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    with tempfile.TemporaryDirectory(prefix="openapi-operation-policy-") as name:
        temp = Path(name)
        repo = temp / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Initial fixture")
        pins = stage(repo, args.upstream)
        runs = []
        for enabled in (False, True):
            policy(repo, enabled)
            head = commit(repo, f"Stage contracts with operation policy {'on' if enabled else 'off'}")
            for selector in (None, SELECTOR):
                runs.append(review(cli, repo, temp / "report.json", base, head, enabled, selector,
                                   candidate))
    output = {"pin": PIN, "pins": pins, "archived_source": ARCHIVED_SOURCE,
              "cli_sha256": cli_sha, "candidate": candidate, "runs": runs}
    if args.candidate_commit:
        output["candidate_commit"] = args.candidate_commit
    args.receipt.write_text(json.dumps(output, indent=2) + "\n")
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
