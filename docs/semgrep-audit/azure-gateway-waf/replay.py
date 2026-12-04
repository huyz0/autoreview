"""Verify exact Azure perimeter rule IDs on pinned and current Terraform source."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from matrix import API, APP, CHECKS, CONTAINER, CONTROLS, EVENT, FRONT, INPUTS, POLICY, PRIVATE, PROPOSED, RAW, WAF

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CHECKPOINT = "5499f7c79e4be074144b8e606739da0668d94b33"
CLI_SHA = "c2143417497e9b32deae8d9923a6978a56db4a0af2082e74580c9a48f53cc568"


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
    for origin, positive, clean in RAW:
        rule = Path(origin).name
        stem = f"terraform/azure/{origin}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, "show", f"{PIN}:{stem}.tf")
        assert re.search(rb"\bid:\s*" + rule.encode() + rb"\s", definition)
        lines = source.decode().splitlines()
        observed_bad = tuple(index + 1 for index, line in enumerate(lines, 1) if f"ruleid: {rule}" in line)
        observed_clean = tuple(index + 1 for index, line in enumerate(lines, 1) if re.fullmatch(r"# pass\s*", line))
        assert (observed_bad, observed_clean) == (positive, clean), (rule, observed_bad, observed_clean)
        path = f"pinned/{rule}/main.tf"
        write(repo, path, source)
        pins.append({"upstream_definition": f"{stem}.yaml", "upstream_id": rule,
                     "definition_sha256": digest(definition), "fixture_path": f"{stem}.tf",
                     "fixture_sha256": digest(source), "replay_path": path,
                     "pinned_positive_lines": positive, "pinned_clean_resource_lines": clean})
    for name, sources in CONTROLS.items():
        for prefix in ("prod", "dev"):
            write(repo, f"{prefix}/current/{name}/variables.tf", INPUTS.encode())
            for filename, contents in sources.items():
                path = f"{prefix}/current/{name}/{filename}"
                data = contents.encode()
                write(repo, path, data)
                if prefix != "prod":
                    continue
                proposal = {}
                for index, line in enumerate(contents.splitlines(), 1):
                    native = line.partition(" # baseline ")[2]
                    check = line.partition(" # proposed ")[2]
                    if native:
                        current.setdefault(native, {}).setdefault(path, []).append(index)
                        if native == WAF:
                            current[native].setdefault(path.replace("prod/", "dev/", 1), []).append(index)
                    if check:
                        future.setdefault(check, {}).setdefault(path, []).append(index)
                        proposal.setdefault(check, []).append(index)
                controls[path] = {"sha256": digest(data), "proposed_hits": proposal}
    return pins, controls, current, future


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
    for finding in report["findings"]:
        location = finding["location"]
        native = finding["source"].get("ruleId", "unknown")
        findings.setdefault(native, {}).setdefault(location["path"], []).append(location["range"]["startLine"])
    return {"label": label, "exact_selector": selector, "fixture_head": head,
            "analysis_coverage": report.get("analysisCoverage", []),
            "native_hits": {rule: {path: sorted(lines) for path, lines in paths.items()}
                            for rule, paths in findings.items()}}


def baseline(cli, repo, output, base, current, *, event_grid_private_endpoints=False):
    kinds = ["azurerm_search_service", "azurerm_api_management", "azurerm_eventgrid_domain", "azurerm_container_group"]
    if event_grid_private_endpoints:
        kinds.remove("azurerm_eventgrid_domain")
    scope = {"paths": ["prod/current/**", "pinned/**"], "resourceTypes": kinds}
    cases = []
    for label, scopes, selector, expected in (
        ("all native IDs, private endpoint policy off", [], None, {}),
        ("exact WAF disabled ID, policy off", [], WAF, {}),
        ("exact private endpoint policy on", [scope], PRIVATE, current[PRIVATE]),
        ("private endpoint policy excluded path", [{**scope, "paths": ["excluded/**"]}], PRIVATE, {}),
        ("private endpoint policy only unaudited kinds", [{**scope, "resourceTypes": kinds[1:]}], PRIVATE, {}),
    ):
        configure(repo, "azurePrivateEndpoints", scopes)
        case = run(cli, repo, output, base, label, selector)
        outcomes = case["native_hits"]
        assert outcomes.get(WAF, {}) == current[WAF], (label, outcomes.get(WAF, {}))
        assert outcomes.get(PRIVATE, {}) == expected, (label, expected, outcomes.get(PRIVATE, {}))
        assert PROPOSED not in outcomes, (label, outcomes)
        assert not case["analysis_coverage"], (label, case["analysis_coverage"])
        cases.append(case)
    return cases


def candidate(cli, repo, output, base, future, checks, *, event_grid_private_endpoints=False):
    cases = []
    family = {APP: "gateway", FRONT: "frontdoor", CONTAINER: "aci", EVENT: "eventgrid", API: "apim"}
    for check in checks:
        paths = [f"prod/current/{family[check]}-*/**"]
        hits = future[check].copy()
        if check == EVENT:
            paths.append("pinned/azure-eventgrid-domain-network-access/**")
            hits["pinned/azure-eventgrid-domain-network-access/main.tf"] = [3, 16]
        scope = {"paths": paths, "resourceTypes": CHECKS[check], "checks": [check]}
        policy, native = POLICY, PROPOSED
        if check == EVENT and event_grid_private_endpoints:
            scope.pop("checks")
            policy, native = "azurePrivateEndpoints", PRIVATE
        for label, scopes, expected in (
            ("off", [], {}), ("on", [scope], hits),
            ("excluded path", [{**scope, "paths": ["excluded/**"]}], {}),
            ("excluded kind", [{**scope, "resourceTypes": ["azurerm_search_service"]}], {}),
            ("inferred kinds", [{key: value for key, value in scope.items() if key != "resourceTypes"}], hits),
        ):
            configure(repo, policy, scopes)
            case = run(cli, repo, output, base, f"candidate {check} {label}", native)
            observed = case["native_hits"].get(native, {})
            assert observed == expected, (check, label, expected, observed)
            assert not case["analysis_coverage"], (check, label, case["analysis_coverage"])
            cases.append(case)
    return cases


def unchanged_frontdoor(cli, output, *, candidate_present):
    repo = output / "unchanged-frontdoor-policy"
    repo.mkdir()
    git(repo, "init", "-q")
    source = CONTROLS["frontdoor-policy-covered"]
    for name in ("policy.tf", "binding.tf"):
        write(repo, name, source[name].encode())
    write(repo, "variables.tf", INPUTS.encode())
    route_header = 'resource "azurerm_cdn_frontdoor_route" '
    topology, header, route = source["route.tf"].partition(route_header)
    assert header == route_header
    write(repo, "topology.tf", topology.encode())
    if candidate_present:
        configure(repo, POLICY, [{"paths": ["route.tf"], "resourceTypes": CHECKS[FRONT], "checks": [FRONT]}])
    else:
        configure(repo, "azurePrivateEndpoints", [{"paths": ["route.tf"], "resourceTypes": CHECKS[FRONT]}])
    base = commit(repo, "Policy association already exists in this module")
    write(repo, "route.tf", (header + route).encode())
    selector = PROPOSED if candidate_present else PRIVATE
    case = run(cli, repo, output, base, "Front Door route changes with existing policy association", selector)
    assert not case["native_hits"].get(selector), case
    assert not case["analysis_coverage"], case
    case["fixture_base"] = base
    return case


def unchanged_gateway_policy(cli, output, *, candidate_present):
    repo = output / "unchanged-gateway-policy"
    repo.mkdir()
    git(repo, "init", "-q")
    source = CONTROLS["gateway-bound-disabled-policy"]
    write(repo, "policy.tf", source["policy.tf"].encode())
    write(repo, "variables.tf", INPUTS.encode())
    scope = {"paths": ["gateway.tf"], "resourceTypes": CHECKS[APP], "checks": [APP]}
    if candidate_present:
        configure(repo, POLICY, [scope])
    else:
        configure(repo, "azurePrivateEndpoints", [])
    base = commit(repo, "Disabled WAF policy already exists in this module")
    write(repo, "gateway.tf", source["gateway.tf"].encode())
    selector = PROPOSED if candidate_present else WAF
    case = run(cli, repo, output, base, "Application Gateway links an unchanged disabled WAF policy", selector)
    expected = {"gateway.tf": [5]} if candidate_present else {}
    assert case["native_hits"].get(selector, {}) == expected, case
    assert not case["analysis_coverage"], case
    if candidate_present:
        report = json.loads((output / "report.json").read_bytes())
        finding = next(item for item in report["findings"] if item["source"].get("ruleId") == PROPOSED)
        assert any(site["path"] == "policy.tf" and site["range"]["startLine"] == 6
                   for site in finding["relatedLocations"]), finding
    case["fixture_base"] = base
    return case


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("upstream", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("checkout", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--candidate", metavar="COMMIT")
    parser.add_argument("--check", choices=CHECKS, action="append", help="Replay only the named candidate checks")
    parser.add_argument("--event-grid-private-endpoints", action="store_true",
                        help="Expect the existing private endpoint policy and rule ID for Event Grid")
    args = parser.parse_args()
    checks = tuple(dict.fromkeys(args.check or CHECKS)) if args.candidate else ()
    if args.check and not args.candidate:
        parser.error("--check requires --candidate")
    sha = digest(args.cli.read_bytes())
    if not args.candidate:
        assert sha == CLI_SHA
    assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == CHECKPOINT
    with tempfile.TemporaryDirectory(prefix="autoreview-azure-perimeter-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        pins, controls, current, future = stage(repo, args.upstream)
        cases = baseline(args.cli, repo, output, base, current,
                         event_grid_private_endpoints=args.event_grid_private_endpoints)
        if args.candidate:
            cases.extend(candidate(args.cli, repo, output, base, future, checks,
                                   event_grid_private_endpoints=args.event_grid_private_endpoints))
        cases.append(unchanged_frontdoor(args.cli, output, candidate_present=FRONT in checks))
        cases.append(unchanged_gateway_policy(args.cli, output, candidate_present=APP in checks))
    receipt = {"semgrep_pin": PIN, "source_checkpoint": CHECKPOINT, "cli_commit": args.candidate or CHECKPOINT,
               "cli_sha256": sha, "pinned_fixtures": pins, "control_fixtures": controls, "cases": cases}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
