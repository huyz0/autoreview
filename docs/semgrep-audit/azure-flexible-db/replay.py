"""Verify exact Azure Flexible Server native findings over pinned and current declarations."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from matrix import BACKUPS, CONTROLS, INPUTS, MYSQL, MYSQL_CONFIG, PG, PG_CONFIG, POLICY, RAW, SETTINGS

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CHECKPOINT = "e74c388fd1a334bb4be7911f298009635ac1d2d9"
CLI_SHA = "1ede733adc76b6428b531ff33f13b06edf89b4e23f27faf4906e25587278f583"
FLEX_PIN = "azure-postgresql-flexi-server-geo-backup-enabled"
CHECKS = ("secureTransport", "logConnections", "logCheckpoints", "connectionThrottling", "explicitTls13Floor")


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
    pins, controls = [], {}
    for origin, expected_bad, expected_clean in RAW:
        rule = Path(origin).name
        stem = f"terraform/azure/{origin}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        fixture = git(upstream, "show", f"{PIN}:{stem}.tf")
        assert re.search(rb"\bid:\s*" + rule.encode() + rb"\s", definition)
        lines = fixture.decode().splitlines()
        bad = tuple(index + 1 for index, line in enumerate(lines, 1) if f"ruleid: {rule}" in line)
        clean = tuple(index + 1 for index, line in enumerate(lines, 1) if re.fullmatch(r"# pass\s*", line))
        assert (bad, clean) == (expected_bad, expected_clean), (rule, bad, clean)
        path = f"prod/pinned/{rule}/main.tf"
        write(repo, path, fixture)
        pins.append({"upstream_path": f"{stem}.yaml", "upstream_id": rule,
                     "definition_sha256": digest(definition), "fixture_path": f"{stem}.tf",
                     "fixture_sha256": digest(fixture), "replay_path": path,
                     "pinned_positive_lines": bad, "explicit_clean_resource_lines": clean})
    for name, (server, settings) in CONTROLS.items():
        directory = f"prod/current/{name}"
        write(repo, f"{directory}/variables.tf", INPUTS.encode())
        write(repo, f"{directory.replace('prod/', 'dev/', 1)}/variables.tf", INPUTS.encode())
        files = {"server.tf": server}
        if settings:
            files["parameters.tf"] = settings
        for filename, source in files.items():
            path = f"{directory}/{filename}"
            data = source.encode()
            write(repo, path, data)
            write(repo, path.replace("prod/", "dev/", 1), data)
            hits = {}
            for index, line in enumerate(source.splitlines(), 1):
                check = line.partition(" # check ")[2]
                if check:
                    hits.setdefault(check, []).append(index)
            controls[path] = {"source_sha256": digest(data), "anchors": hits}
    return pins, controls


def configure(repo, policy, scopes):
    content = {"artifactChecks": {"terraformPolicies": {policy: scopes}}}
    write(repo, ".autoreview/config.yaml", json.dumps(content).encode() + b"\n")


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
    other_findings = Counter()
    for finding in report["findings"]:
        location = finding["location"]
        native = finding["source"].get("ruleId", "unknown")
        if native not in (BACKUPS, SETTINGS):
            other_findings[native] += 1
            continue
        findings.setdefault(native, {}).setdefault(location["path"], []).append(location["range"]["startLine"])
    return {"label": label, "exact_selector": selector, "fixture_head": head,
            "analysis_coverage": report.get("analysisCoverage", []),
            "other_finding_counts": dict(sorted(other_findings.items())),
            "native_hits": {rule: {path: sorted(lines) for path, lines in paths.items()}
                            for rule, paths in findings.items()}}


def baseline(cli, repo, output, base, controls, *, mysql_candidate=False):
    scope = {"paths": ["prod/**"], "resourceTypes": [PG, MYSQL]}
    expected = {f"prod/pinned/{FLEX_PIN}/main.tf": [35, 44]}
    for path, details in controls.items():
        if "/pg-" in path or (mysql_candidate and "/mysql-" in path):
            if "geoBackup" in details["anchors"]:
                expected[path] = details["anchors"]["geoBackup"]
    cases = []
    for label, scopes, selector, hits in (
        ("all IDs, backup policy disabled", [], None, {}),
        ("exact backup ID, policy enabled", [scope], BACKUPS, expected),
        ("exact backup ID, unrelated path", [{**scope, "paths": ["other/**"]}], BACKUPS, {}),
        ("exact backup ID, unrelated resource kinds", [{**scope, "resourceTypes": [PG_CONFIG, MYSQL_CONFIG]}], BACKUPS, {}),
    ):
        configure(repo, "databaseBackups", scopes)
        case = run(cli, repo, output, base, label, selector)
        assert case["native_hits"].get(BACKUPS, {}) == hits, (label, hits, case)
        assert not case["analysis_coverage"], (label, case["analysis_coverage"])
        cases.append(case)
    return cases


def candidate(cli, repo, output, base, controls):
    cases = []
    configure(repo, POLICY, [{"paths": ["prod/pinned/**"], "checks": CHECKS}])
    raw = run(cli, repo, output, base, "all parameter policies scoped to raw pins", SETTINGS)
    assert not raw["native_hits"].get(SETTINGS) and not raw["analysis_coverage"], raw
    cases.append(raw)
    for check in CHECKS:
        scope = {"paths": ["prod/current/**"], "resourceTypes": [PG_CONFIG, MYSQL_CONFIG], "checks": [check]}
        expected = {path: details["anchors"][check] for path, details in controls.items()
                    if check in details["anchors"]}
        for label, scopes, hits in (
            ("off", [], {}), ("on", [scope], expected),
            ("outside path", [{**scope, "paths": ["other/**"]}], {}),
            ("outside kind", [{**scope, "resourceTypes": ["azurerm_storage_account"]}], {}),
            ("inferred kinds", [{"paths": scope["paths"], "checks": scope["checks"]}], expected),
        ):
            configure(repo, POLICY, scopes)
            case = run(cli, repo, output, base, f"{check} {label}", SETTINGS)
            assert case["native_hits"].get(SETTINGS, {}) == hits, (check, label, hits, case)
            assert not case["analysis_coverage"], (check, label, case["analysis_coverage"])
            cases.append(case)
    return cases


def unchanged_server(cli, output, *, candidate_present):
    repo = output / "unchanged-server"
    repo.mkdir()
    git(repo, "init", "-q")
    server, settings = CONTROLS["pg-transport-off"]
    prefix = "prod/current/pg-transport-off"
    destination = f"{prefix}/parameters.tf"
    write(repo, f"{prefix}/variables.tf", INPUTS.encode())
    write(repo, f"{prefix}/server.tf", server.encode())
    scope = {"paths": [destination], "resourceTypes": [PG_CONFIG]}
    if candidate_present:
        configure(repo, POLICY, [{**scope, "checks": ["secureTransport"]}])
    else:
        configure(repo, "databaseBackups", [scope])
    base = commit(repo, "Provider-shaped Flexible Server already in snapshot")
    write(repo, destination, settings.encode())
    selector = SETTINGS if candidate_present else BACKUPS
    case = run(cli, repo, output, base, "only runtime configuration changes", selector)
    exact_line = next(index for index, line in enumerate(settings.splitlines(), 1) if "# check" in line)
    assert case["native_hits"].get(selector, {}) == ({destination: [exact_line]} if candidate_present else {}), case
    assert not case["analysis_coverage"], case
    case["fixture_base"] = base
    return case


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("upstream", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("checkout", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--candidate", metavar="COMMIT")
    args = parser.parse_args()
    cli_hash = digest(args.cli.read_bytes())
    if not args.candidate:
        assert cli_hash == CLI_SHA
    assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == CHECKPOINT
    with tempfile.TemporaryDirectory(prefix="autoreview-azure-flexible-db-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        pins, controls = stage(repo, args.upstream)
        cases = baseline(args.cli, repo, output, base, controls, mysql_candidate=bool(args.candidate))
        if args.candidate:
            cases.extend(candidate(args.cli, repo, output, base, controls))
        cases.append(unchanged_server(args.cli, output, candidate_present=bool(args.candidate)))
    receipt = {"semgrep_pin": PIN, "source_checkpoint": CHECKPOINT, "cli_commit": args.candidate or CHECKPOINT,
               "cli_sha256": cli_hash, "pins": pins, "control_fixtures": controls, "cases": cases}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
