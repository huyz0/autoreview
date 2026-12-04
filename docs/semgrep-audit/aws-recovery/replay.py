"""Replay AWS lifecycle and Athena pins against the archived test-built CLI."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from matrix import ATHENA, ATHENA_OVERRIDE, ATHENA_PROPOSED, BACKUPS, CONTROLS, RAW, RDS, VARS, VERSIONING

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CHECKPOINT = "5499f7c79e4be074144b8e606739da0668d94b33"
CLI_SHA = "c2143417497e9b32deae8d9923a6978a56db4a0af2082e74580c9a48f53cc568"
CURRENT_IDS = (RDS, ATHENA_OVERRIDE)
BACKUP_KINDS = ["aws_elasticache_cluster", "aws_elasticache_replication_group"]
ATHENA_KINDS = ["aws_athena_database", "aws_athena_workgroup"]
ATHENA_KEYS = {"aws-athena-database-unencrypted": 4, "aws-athena-workgroup-unencrypted": 26,
               "missing-athena-workgroup-encryption": 10}


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, "-c", "user.name=Fixture replay", "-c",
                                    "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
                                    *args], stderr=subprocess.PIPE)


def write(repo, path, content):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)


def commit(repo, label):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", label)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def digest(content):
    return hashlib.sha256(content).hexdigest()


def stage(repo, upstream):
    pins, controls, current, future = [], {}, {}, {}
    for origin, native, pos, clean, observed in RAW:
        rule = Path(origin).name
        stem = f"terraform/aws/{origin}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, "show", f"{PIN}:{stem}.tf")
        assert re.search(rb"\bid:\s*" + rule.encode() + rb"\s", definition)
        markers = {}
        for marker, anchors in (("ruleid", pos), ("ok", clean), ("todoruleid", None)):
            pattern = re.compile(rf"#\s*{marker}:\s*{rule}\b")
            lines = tuple(index + 1 for index, value in enumerate(source.decode().splitlines(), 1)
                          if pattern.search(value))
            assert anchors is None or lines == anchors, (rule, marker, lines, anchors)
            markers[marker] = lines
        path = f"pinned/{rule}/main.tf"
        write(repo, path, source)
        pins.append({"upstream_definition": f"{stem}.yaml", "upstream_id": rule,
                     "definition_sha256": digest(definition), "fixture_path": f"{stem}.tf",
                     "fixture_sha256": digest(source), "replay_path": path, "native_id": native,
                     "pinned_markers": markers, "current_native_lines": observed})
        if native:
            current.setdefault(native, {})[path] = list(observed)
        if rule in ATHENA_KEYS:
            future.setdefault(ATHENA, {})[path] = [ATHENA_KEYS[rule]]
    for name, module in CONTROLS.items():
        for prefix in ("prod", "dev"):
            write(repo, f"{prefix}/current/{name}/variables.tf", VARS.encode())
            for filename, contents in module.items():
                path = f"{prefix}/current/{name}/{filename}"
                data = contents.encode()
                write(repo, path, data)
                if prefix != "prod":
                    continue
                anchors = {}
                for index, line in enumerate(contents.splitlines(), 1):
                    native = line.partition(" # baseline ")[2]
                    check = line.partition(" # proposed ")[2]
                    if native:
                        current.setdefault(native, {}).setdefault(path, []).append(index)
                        if native in (*CURRENT_IDS, VERSIONING):
                            current[native].setdefault(path.replace("prod/", "dev/", 1), []).append(index)
                    if check:
                        future.setdefault(check, {}).setdefault(path, []).append(index)
                        anchors.setdefault(check, []).append(index)
                controls[path] = {"sha256": digest(data), "proposed_hits": anchors}
    return pins, controls, current, future


def configure(repo, *, versioning=False, policies=None):
    config = {"artifactChecks": {"terraformS3VersioningRequired": versioning,
                                 "terraformPolicies": policies or {}}}
    write(repo, ".autoreview/config.yaml", json.dumps(config).encode() + b"\n")


def run(cli, repo, output, base, label, selector):
    head = commit(repo, label)
    path = output / "report.json"
    path.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(output / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selector:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = selector
    execution = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", path], cwd=repo, env=env, capture_output=True, timeout=50,
    )
    assert path.is_file(), execution.stderr.decode()
    assert execution.returncode in (0, 1), execution.stderr.decode()
    report = json.loads(path.read_bytes())
    assert report["target"]["commits"]["head"] == head
    findings = {}
    for finding in report["findings"]:
        location = finding["location"]
        native = finding["source"].get("ruleId", "unknown")
        findings.setdefault(native, {}).setdefault(location["path"], []).append(location["range"]["startLine"])
    return {"label": label, "exact_selector": selector, "fixture_head": head,
            "analysis_coverage": report.get("analysisCoverage", []),
            "native_hits": {rule: {path: sorted(lines) for path, lines in paths.items()}
                            for rule, paths in findings.items()}}


def baseline(cli, repo, output, base, current, future, *, cache_candidate=False):
    scope = {"paths": ["prod/current/**", "pinned/**"], "resourceTypes": BACKUP_KINDS}
    backup_hits = current[BACKUPS].copy()
    if cache_candidate:
        backup_hits.update(future["replicationGroupRetention"])
    cases = []
    for label, versioning, backups, selector, want_versioning, want_backups in (
        ("all rules and both policies off", False, [], None, {}, {}),
        ("exact RDS retention, policies off", False, [], RDS, {}, {}),
        ("exact existing Athena override, policies off", False, [], ATHENA_OVERRIDE, {}, {}),
        ("exact S3 versioning policy on", True, [], VERSIONING, current[VERSIONING], {}),
        ("exact cache backup policy on", False, [scope], BACKUPS, {}, backup_hits),
        ("exact cache backup policy other path", False, [{**scope, "paths": ["excluded/**"]}], BACKUPS, {}, {}),
        ("exact cache backup policy other kind", False, [{**scope, "resourceTypes": ["aws_s3_bucket"]}], BACKUPS, {}, {}),
    ):
        configure(repo, versioning=versioning, policies={"databaseBackups": backups})
        case = run(cli, repo, output, base, label, selector)
        outcomes = case["native_hits"]
        expected = {RDS: current[RDS], ATHENA_OVERRIDE: current[ATHENA_OVERRIDE],
                    BACKUPS: want_backups, VERSIONING: want_versioning}
        for rule, want in expected.items():
            assert outcomes.get(rule, {}) == want, (label, rule, want, outcomes.get(rule, {}))
        assert not case["analysis_coverage"], (label, case["analysis_coverage"])
        cases.append(case)
    return cases


def versioning_sibling_case(cli, output):
    repo = output / "versioning-sibling"
    repo.mkdir()
    git(repo, "init", "-q")
    module = CONTROLS["s3-split-suspended"]
    for name, value in module.items():
        if name == "bucket.tf":
            write(repo, name, value.encode())
    configure(repo, versioning=True)
    base = commit(repo, "Bucket already in the snapshot")
    write(repo, "versioning.tf", module["versioning.tf"].encode())
    case = run(cli, repo, output, base, "split S3 versioning change with unchanged bucket", VERSIONING)
    line = next(index for index, value in enumerate(module["versioning.tf"].splitlines(), 1) if "# baseline" in value)
    assert case["native_hits"].get(VERSIONING, {}) == {"versioning.tf": [line]}, case
    assert not case["analysis_coverage"], case
    case["fixture_base"] = base
    return case


def candidate(cli, repo, output, base, future):
    cases = []
    scope = {"paths": ["prod/current/athena-*/**", "pinned/**"], "resourceTypes": ATHENA_KINDS,
             "checks": [ATHENA]}
    for label, scopes, hits in (
        ("Athena result policy off", [], {}),
        ("Athena result policy on", [scope], future[ATHENA]),
        ("Athena result policy excluded path", [{**scope, "paths": ["excluded/**"]}], {}),
        ("Athena result policy excluded kind", [{**scope, "resourceTypes": ["aws_s3_bucket"]}], {}),
        ("Athena result policy inferred kinds", [{k:v for k,v in scope.items() if k != "resourceTypes"}], future[ATHENA]),
    ):
        configure(repo, policies={"awsAthenaResultRequirements": scopes})
        case = run(cli, repo, output, base, label, ATHENA_PROPOSED)
        assert case["native_hits"].get(ATHENA_PROPOSED, {}) == hits, (label, hits, case)
        assert not case["analysis_coverage"], (label, case["analysis_coverage"])
        cases.append(case)
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("upstream", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("checkout", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--candidate", metavar="COMMIT")
    args = parser.parse_args()
    sha = digest(args.cli.read_bytes())
    if not args.candidate:
        assert sha == CLI_SHA
    assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == CHECKPOINT
    with tempfile.TemporaryDirectory(prefix="autoreview-aws-recovery-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        pins, controls, current, future = stage(repo, args.upstream)
        cases = baseline(args.cli, repo, output, base, current, future, cache_candidate=bool(args.candidate))
        cases.append(versioning_sibling_case(args.cli, output))
        if args.candidate:
            cases.extend(candidate(args.cli, repo, output, base, future))
    receipt = {"semgrep_pin": PIN, "source_checkpoint": CHECKPOINT, "cli_commit": args.candidate or CHECKPOINT,
               "cli_sha256": sha, "pinned_fixtures": pins, "control_fixtures": controls, "cases": cases}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
