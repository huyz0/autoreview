"""Replay pinned and current Compute Engine guest policy declarations."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from matrix import CHECKS, COMPUTE, CONTROLS, INTEGRITY, OS_LOGIN, POLICY, PROJECT, PROJECT_ITEM, RAW, SERIAL

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CHECKPOINT = "d325497e81517c9d2446851ac2e6eb6a63c921e4"
CLI_SHA = "1c8d2d646e9fee3aa6c42fd5c2c00a0adae58e714eb85bbd44c9541ef5cf50b3"
NATIVE_IDS = (INTEGRITY, OS_LOGIN, SERIAL)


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
    pins, controls, expected, proposed = [], {}, {}, {}
    for origin, rule, bad, clean, native_lines in RAW:
        upstream_id = Path(origin).name
        stem = f"terraform/gcp/{origin}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        fixture = git(upstream, "show", f"{PIN}:{stem}.tf")
        assert re.search(rb"\bid:\s*" + upstream_id.encode() + rb"\s", definition)
        markers = {}
        for marker, anchors in (("ruleid", bad), ("ok", clean)):
            pattern = re.compile(rf"#\s*{marker}:\s*{upstream_id}\b")
            observed = tuple(index + 1 for index, line in enumerate(fixture.decode().splitlines(), 1)
                             if pattern.search(line))
            assert observed == anchors, (upstream_id, marker, observed, anchors)
            markers[marker] = observed
        path = f"pinned/{upstream_id}/main.tf"
        write(repo, path, fixture)
        pins.append({"upstream_path": f"{stem}.yaml", "upstream_id": upstream_id,
                     "definition_sha256": digest(definition), "fixture_path": f"{stem}.tf",
                     "fixture_sha256": digest(fixture), "native_id": rule, "replay_path": path,
                     "pinned_marker_lines": markers, "expected_native_lines": native_lines})
        expected.setdefault(rule, {})[path] = list(native_lines)
    for name, module in CONTROLS.items():
        for filename, source in module.items():
            path = f"prod/current/{name}/{filename}"
            mirror = path.replace("prod/", "dev/", 1)
            data = source.encode()
            write(repo, path, data)
            write(repo, mirror, data)
            anchor = {}
            for index, line in enumerate(source.splitlines(), 1):
                baseline = line.partition(" # baseline ")[2]
                check = line.partition(" # proposed ")[2]
                if baseline:
                    expected.setdefault(baseline, {}).setdefault(path, []).append(index)
                    if baseline in NATIVE_IDS:
                        expected[baseline].setdefault(mirror, []).append(index)
                if check:
                    assert check in CHECKS, check
                    proposed.setdefault(check, {}).setdefault(path, []).append(index)
                    anchor.setdefault(check, []).append(index)
            controls[path] = {"sha256": digest(data), "proposed_hits": anchor}
    return pins, controls, expected, proposed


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
        if native.startswith("duplicate-code"):
            other_findings[native] += 1
            continue
        findings.setdefault(native, {}).setdefault(location["path"], []).append(location["range"]["startLine"])
    return {"label": label, "exact_selector": selector, "fixture_head": head,
            "analysis_coverage": report.get("analysisCoverage", []),
            "other_finding_counts": dict(sorted(other_findings.items())),
            "native_hits": {rule: {path: sorted(lines) for path, lines in paths.items()}
                            for rule, paths in findings.items()}}


def baseline(cli, repo, output, base, expected):
    scope = {"paths": ["prod/current/**"], "resourceTypes": [PROJECT, PROJECT_ITEM], "checks": ["projectOsLogin"]}
    cases = []
    for label, scopes, selector, current_hits in (
        ("all IDs, project policy off", [], None, {}),
        *((f"exact {rule}, policy off", [], rule, {}) for rule in NATIVE_IDS),
        ("project OS Login scope on", [scope], COMPUTE, expected[COMPUTE]),
        ("project OS Login scope unrelated path", [{**scope, "paths": ["unused/**"]}], COMPUTE, {}),
        ("project OS Login scope unrelated kind", [{**scope, "resourceTypes": ["google_compute_instance"]}], COMPUTE, {}),
    ):
        configure(repo, POLICY, scopes)
        case = run(cli, repo, output, base, label, selector)
        assert case["native_hits"].get(COMPUTE, {}) == current_hits, (label, current_hits, case)
        for rule in NATIVE_IDS:
            assert case["native_hits"].get(rule, {}) == expected[rule], (label, rule, expected[rule], case)
        assert not case["analysis_coverage"], (label, case["analysis_coverage"])
        cases.append(case)
    return cases


def candidate(cli, repo, output, base, targets):
    cases = []
    for check, kinds in CHECKS.items():
        family = {"inheritedOsLogin": "oslogin", "inheritedSerialConsole": "serial"}.get(check, "shielded")
        paths = [f"prod/current/{family}-*/**"]
        scope = {"paths": paths, "resourceTypes": kinds, "checks": [check]}
        for label, scopes, hits in (
            ("off", [], {}), ("on", [scope], targets[check]),
            ("excluded path", [{**scope, "paths": ["unrelated/**"]}], {}),
            ("excluded kind", [{**scope, "resourceTypes": [PROJECT]}], {}),
            ("inferred kinds", [{"paths": paths, "checks": [check]}], targets[check]),
        ):
            configure(repo, POLICY, scopes)
            case = run(cli, repo, output, base, f"{check} {label}", COMPUTE)
            assert case["native_hits"].get(COMPUTE, {}) == hits, (check, label, hits, case)
            assert not case["analysis_coverage"], (check, label, case["analysis_coverage"])
            cases.append(case)
    return cases


def unchanged_project(cli, output, *, candidate_present):
    repo = output / "unchanged-project"
    repo.mkdir()
    git(repo, "init", "-q")
    module = "oslogin-inherits-project-disabled"
    prefix = f"prod/current/{module}"
    vm_path = f"{prefix}/vm.tf"
    write(repo, f"{prefix}/project.tf", CONTROLS[module]["project.tf"].encode())
    check = "inheritedOsLogin" if candidate_present else "projectOsLogin"
    configure(repo, POLICY, [{"paths": [vm_path], "resourceTypes": CHECKS["inheritedOsLogin"], "checks": [check]}])
    base = commit(repo, "Project metadata exists in earlier snapshot")
    write(repo, vm_path, CONTROLS[module]["vm.tf"].encode())
    case = run(cli, repo, output, base, "only VM changes; explicit project setting stays in same module", COMPUTE)
    assert case["native_hits"].get(COMPUTE, {}) == ({vm_path: [1]} if candidate_present else {}), case
    assert not case["analysis_coverage"], case
    case["fixture_base"] = base
    return case


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("upstream", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("checkout", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--receipt", type=Path, required=True)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--candidate", metavar="COMMIT")
    modes.add_argument("--detector-commit", metavar="COMMIT",
                       help="verify existing baseline behavior on a later tested checkpoint")
    args = parser.parse_args()
    sha = digest(args.cli.read_bytes())
    if not args.candidate and not args.detector_commit:
        assert sha == CLI_SHA
    assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == CHECKPOINT
    with tempfile.TemporaryDirectory(prefix="autoreview-gcp-guest-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        pins, controls, expected, targets = stage(repo, args.upstream)
        cases = baseline(args.cli, repo, output, base, expected)
        if args.candidate:
            cases.extend(candidate(args.cli, repo, output, base, targets))
        cases.append(unchanged_project(args.cli, output, candidate_present=bool(args.candidate)))
    receipt = {"semgrep_pin": PIN, "source_checkpoint": CHECKPOINT,
               "cli_commit": args.candidate or args.detector_commit or CHECKPOINT,
               "cli_sha256": sha, "pins": pins, "control_fixtures": controls, "cases": cases}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
