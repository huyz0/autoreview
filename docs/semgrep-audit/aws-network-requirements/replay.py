"""Replay seven AWS network pins against a verified CLI and stage new policy controls."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from matrix import (
    BASELINE_ID, CONTROLS, NATIVE, PIN, POLICY, PROVIDER_EVIDENCE, RAW,
    UNMARKED_CLEAN_RESOURCES,
)

CHECKPOINT = "2defa0ef2bfe3e408f82f196c74d1b223bf86727"
ARCHIVED_COMMIT = "d2d645011b38c6f87d57ff45190c56ee80bdbbdb"
ARCHIVED_SHA = "10cdf604b4d1ff39243a858f4117e0980a2789a4854a1c1d04973336e78676c8"
BASELINE_SOURCE = (
    "crates/core/src/analyzers/terraform/aws_network.rs",
    "crates/core/src/analyzers/terraform/aws_configuration.rs",
)


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def write(repo, relative, payload):
    target = repo / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(payload)


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def digest(payload):
    return hashlib.sha256(payload).hexdigest()


def stage(repo, upstream, declarations_only):
    fixtures, scopes, expected, supplementary = [], [], {}, {}
    for stem, kinds, check, hits in RAW:
        rule_id = Path(stem).name
        upstream_path = f"terraform/aws/{stem}.yaml"
        fixture_path = f"terraform/aws/{stem}.tf"
        definition = git(upstream, "show", f"{PIN}:{upstream_path}")
        fixture = git(upstream, "show", f"{PIN}:{fixture_path}")
        assert re.search(rb"\bid:\s*" + rule_id.encode() + rb"\s", definition)
        path = f"prod/pinned/{rule_id}.tf"
        write(repo, path, fixture)
        write(repo, path.replace("prod/", "dev/", 1), fixture)
        markers = {}
        for marker in ("ruleid", "ok"):
            pattern = re.compile(rf"\b{marker}:\s*{re.escape(rule_id)}\b")
            markers[marker] = [line + 1 for line, value in enumerate(fixture.decode().splitlines(), 1)
                               if pattern.search(value)]
        fixtures.append({
            "upstream_id": rule_id,
            "definition_path": upstream_path,
            "definition_sha256": digest(definition),
            "fixture_path": fixture_path,
            "fixture_sha256": digest(fixture),
            "fixture_markers_next_line": markers,
            "unmarked_clean_resource_lines": UNMARKED_CLEAN_RESOURCES.get(rule_id, ()),
            "replay_path": path,
            "proposed_check": check,
            "proposed_hits": list(hits) if hits is not None else None,
        })
        if hits is not None:
            scopes.append({"paths": [path], "resourceTypes": list(kinds), "checks": [check]})
            expected[path] = list(hits)
    for name, (kinds, checks, source) in CONTROLS.items():
        path = f"prod/controls/{name}"
        payload = source.encode()
        write(repo, path, payload)
        write(repo, path.replace("prod/", "dev/", 1), payload)
        if not declarations_only or name != "acl-priority.tf":
            scopes.append({"paths": [path], "resourceTypes": list(kinds), "checks": list(checks)})
        lines = []
        for line, value in enumerate(source.splitlines(), 1):
            if value.endswith("# hit"):
                lines.append(line)
            elif value.endswith("# hit x2"):
                lines.extend([line, line])
        if lines and (not declarations_only or name != "acl-priority.tf"):
            expected[path] = lines
        supplementary[path] = {"sha256": digest(payload), "proposed_hits": lines}
    return fixtures, scopes, expected, supplementary


def replay(cli, repo, output, base, label, *, config=None, selector=None):
    if config is not None:
        write(repo, ".autoreview/config.yaml", json.dumps(config).encode() + b"\n")
    head = commit(repo, label)
    report_path = output / "report.json"
    report_path.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(output / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selector:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = selector
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report_path],
        cwd=repo, env=env, capture_output=True, timeout=50,
    )
    assert report_path.is_file(), run.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"]["head"] == head
    assert run.returncode in (0, 1), (run.returncode, run.stderr.decode())
    hits = {}
    for finding in report["findings"]:
        location = finding["location"]
        rule_id = finding["source"].get("ruleId", "unknown")
        hits.setdefault(rule_id, {}).setdefault(location["path"], []).append(
            location["range"]["startLine"]
        )
    return {"case": label, "fixture_commit": head, "selector": selector,
            "analysis_coverage": report.get("analysisCoverage", []),
            "native_hits": {key: {path: sorted(lines) for path, lines in values.items()}
                            for key, values in hits.items()}}


def baseline_control_hits():
    name = "security-group-descriptions.tf"
    source = CONTROLS[name][2]
    line = next(line for line, value in enumerate(source.splitlines(), 1)
                if 'cidr_ipv4         = "0.0.0.0/0"' in value)
    return {f"{scope}/controls/{name}": [line] for scope in ("prod", "dev")}


def candidate_cases(scopes, expected):
    yield "policy off", [], {}
    yield "matching path and resource", scopes, expected
    yield "nonmatching path", [{**scope, "paths": ["excluded/**"]} for scope in scopes], {}
    yield "nonmatching resource", [
        {**scope, "resourceTypes": ["aws_route_table"]} for scope in scopes
    ], {}
    yield "inferred resources", [
        {"paths": scope["paths"], "checks": scope["checks"]} for scope in scopes
    ], expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("checkpoint_worktree", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--candidate", metavar="DETECTOR_COMMIT")
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    assert git(args.upstream, "rev-parse", "HEAD").decode().strip() == PIN
    cli_sha = digest(args.cli.read_bytes())
    comparison = {}
    if not args.candidate:
        assert cli_sha == ARCHIVED_SHA, cli_sha
        assert git(args.checkpoint_worktree, "rev-parse", "HEAD").decode().strip() == CHECKPOINT
        for path in BASELINE_SOURCE:
            old = git(args.checkpoint_worktree, "show", f"{ARCHIVED_COMMIT}:{path}")
            current = git(args.checkpoint_worktree, "show", f"{CHECKPOINT}:{path}")
            assert old == current, path
            comparison[path] = digest(current)
    with tempfile.TemporaryDirectory(prefix="autoreview-aws-network-fixtures-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        fixtures, scopes, expected, supplemental = stage(repo, args.upstream, declarations_only=bool(args.candidate))
        if args.candidate:
            cases = []
            for label, selected, hits in candidate_cases(scopes, expected):
                config = {"artifactChecks": {"terraformPolicies": {POLICY: selected}}}
                case = replay(args.cli, repo, output, base, label, config=config, selector=NATIVE)
                assert not case["analysis_coverage"], case
                assert case["native_hits"].get(NATIVE, {}) == hits, (case, hits)
                cases.append(case)
        else:
            cases = [replay(args.cli, repo, output, base, "all current native IDs"),
                     replay(args.cli, repo, output, base, "exact existing security group ID",
                            selector=BASELINE_ID)]
            assert cases[1]["native_hits"].get(BASELINE_ID, {}) == baseline_control_hits(), cases[1]
            assert all(not case["analysis_coverage"] for case in cases), cases
    receipt = json.dumps({
        "semgrep_pin": PIN,
        "checkpoint": CHECKPOINT,
        "detector_commit": args.candidate or ARCHIVED_COMMIT,
        "cli_sha256": cli_sha,
        "compared_source_hashes": comparison,
        "policy": POLICY,
        "native_rule_id": NATIVE,
        "deferred": ["networkAclRestrictedProtocol", "networkAclNoWorldSensitiveIngress"],
        "pinned_fixtures": fixtures,
        "supplemental_controls": supplemental,
        "provider_evidence": PROVIDER_EVIDENCE,
        "cases": cases,
    }, indent=2) + "\n"
    if args.receipt:
        args.receipt.write_text(receipt)
    else:
        print(receipt, end="")


if __name__ == "__main__":
    main()
