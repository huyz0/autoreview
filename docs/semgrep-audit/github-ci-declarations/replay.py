"""Replay exact GitHub CI declaration policy findings against the pinned rules."""

import argparse
from hashlib import file_digest
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from fixture_matrix import BRANCH, COOLDOWN, COOLDOWN_PATH, ENV, INHERIT, RULE_IDS, prepare, write


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def commit(repo, label):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", label)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def common_expectations(matrix):
    hits = {rule: {} for rule in (ENV, INHERIT, BRANCH)}
    for mapping in matrix["upstream_mappings"]:
        rule = mapping["native_id"]
        if rule in hits:
            for case in mapping["staged_cases"]:
                if case["positive"]:
                    hits[rule][case["staged_path"]] = case["positive"]
    for path, rules in matrix["control_paths"].items():
        for rule, lines in rules.items():
            hits[rule][path] = lines
    return hits


def replay(cli, repo, output, base, label, config, expected):
    write(repo, ".autoreview/config.yaml", json.dumps({"artifactChecks": config}).encode())
    head = commit(repo, label)
    report_path = output / "report.json"
    report_path.unlink(missing_ok=True)
    result = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--aspects", "security", "--static-only", "--report-json", report_path],
        cwd=repo,
        capture_output=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(RULE_IDS),
                 XDG_CACHE_HOME=str(output / "cache")),
    )
    assert report_path.is_file(), result.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"]["head"] == head
    assert result.returncode == 0 and not report.get("analysisCoverage"), (
        label, result.returncode, report.get("analysisCoverage"), result.stderr.decode(),
    )
    hits = {}
    for finding in report["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in RULE_IDS:
            location = finding["location"]
            hits.setdefault(rule, {}).setdefault(location["path"], []).append(
                location["range"]["startLine"]
            )
    for paths in hits.values():
        for lines in paths.values():
            lines.sort()
    assert hits == expected, (label, hits, expected)
    return {"case": label, "fixture_commit": head, "exact_native_hits": hits}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("detector_commit")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-github-ci-declarations-") as temporary:
        output = Path(temporary)
        staged, repo = output / "staged", output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        matrix = prepare(args.upstream, staged)
        shutil.copytree(staged / "common", repo, dirs_exist_ok=True)
        scopes = {
            ENV: {"paths": [".github/workflows/*.yml"], "forbidWorkflowSecretEnv": True},
            INHERIT: {"paths": [".github/workflows/*.yml"], "allowedInheritedSecretWorkflows":
                      ["./.github/workflows/shared-trusted.yml"]},
            BRANCH: {"paths": [".github/workflows/semgrep-*.yml"], "requirePushBranchAllowlist": True},
        }
        expected = common_expectations(matrix)
        key = "githubActionsDeclarations"
        cases = [replay(args.cli, repo, output, base, "workflow policies off", {}, {})]
        for rule, scope in scopes.items():
            cases.append(replay(args.cli, repo, output, base, rule, {key: [scope]}, {rule: expected[rule]}))
        cases.append(replay(args.cli, repo, output, base, "all workflow policies",
                            {key: list(scopes.values())}, expected))
        cases.append(replay(args.cli, repo, output, base, "nonmatching workflow scopes",
                            {key: [{**scope, "paths": ["other/**"]} for scope in scopes.values()]}, {}))
        for case in matrix["dependabot_cases"]:
            write(repo, COOLDOWN_PATH, (staged / case["input"]).read_bytes())
            expected_cooldown = {COOLDOWN: {COOLDOWN_PATH: case["expected"]}} if case["expected"] else {}
            cases.append(replay(args.cli, repo, output, base, case["label"],
                                {"dependabotMinimumCooldownDays": 7}, expected_cooldown))
        missing = staged / "dependabot/pinned-document-3.yml"
        write(repo, COOLDOWN_PATH, missing.read_bytes())
        cases.append(replay(args.cli, repo, output, base, "missing cooldown with threshold three",
                            {"dependabotMinimumCooldownDays": 3}, {}))
        cases.append(replay(args.cli, repo, output, base, "missing cooldown with policy off", {}, {}))
        for document, lines in ((8, []), (9, [8]), (10, [8])):
            cooldown = staged / f"dependabot/pinned-document-{document}.yml"
            write(repo, COOLDOWN_PATH, cooldown.read_bytes())
            expected_cooldown = {COOLDOWN: {COOLDOWN_PATH: lines}} if lines else {}
            cases.append(replay(args.cli, repo, output, base, f"document {document} with threshold three",
                                {"dependabotMinimumCooldownDays": 3}, expected_cooldown))
    with args.cli.open("rb") as executable:
        cli_sha256 = file_digest(executable, "sha256").hexdigest()
    print(json.dumps({"semgrep_pin": matrix["semgrep_pin"], "detector_commit": args.detector_commit,
                      "cli_sha256": cli_sha256, "upstream_mappings": matrix["upstream_mappings"],
                      "cases": cases}, indent=2))


if __name__ == "__main__":
    main()
