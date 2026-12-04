"""Replay both pinned AWS NACL definitions and source-only topology controls."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from matrix import ALL_PROTOCOLS, BASELINE_POLICY, BASELINE_SG, CONTROLS, DEFERRED, WORLD_INGRESS

CHECKPOINT = "e74c388fd1a334bb4be7911f298009635ac1d2d9"
BASELINE_SHA = "1ede733adc76b6428b531ff33f13b06edf89b4e23f27faf4906e25587278f583"
PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RAW = {"aws-network-acl-allows-all-ports": (27, 5), "aws-network-acl-allows-public-ingress": (63, 65)}
CONTROL_PREFIX = "prod/controls/"
CANDIDATE_POLICY = "awsNetworkAclRequirements"
ACL_KINDS = ["aws_network_acl", "aws_default_network_acl", "aws_network_acl_rule"]
RULE_KEYS = {ALL_PROTOCOLS: "noEffectiveAllProtocols", WORLD_INGRESS: "noWorldSensitiveIngress"}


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
    pins, controls, expected = [], {}, {}
    for rule_id, (positives, clean) in RAW.items():
        stem = f"terraform/aws/security/{rule_id}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, "show", f"{PIN}:{stem}.tf")
        assert re.search(rb"\bid:\s*" + rule_id.encode() + rb"\s", definition)
        anchors = {}
        for marker, count in (("ruleid", positives), ("ok", clean)):
            pattern = re.compile(rf"#\s*{marker}:\s*{rule_id}\b")
            anchors[marker] = [line + 1 for line, value in enumerate(source.decode().splitlines(), 1)
                               if pattern.search(value)]
            assert len(anchors[marker]) == count, (rule_id, marker, anchors[marker])
        path = f"pinned/{rule_id}/main.tf"
        write(repo, path, source)
        pins.append({"id": rule_id, "definition": f"{stem}.yaml", "fixture": f"{stem}.tf",
                     "definition_sha256": digest(definition), "fixture_sha256": digest(source),
                     "fixture_markers_next_line": anchors, "replay_path": path})
    for phase, modules in (("bounded", CONTROLS), ("deferred", DEFERRED)):
        for module, files in modules.items():
            for filename, source in files.items():
                path = f"{CONTROL_PREFIX}{phase}/{module}/{filename}"
                payload = source.encode()
                write(repo, path, payload)
                write(repo, path.replace("prod/", "dev/", 1), payload)
                hints = {}
                for line, text in enumerate(source.splitlines(), 1):
                    expected_ids = text.partition(" # expect ")[2]
                    for rule in expected_ids.split(",") if expected_ids else []:
                        assert rule in RULE_KEYS, rule
                        hints.setdefault(rule, []).append(line)
                    baseline_native = text.partition(" # baseline ")[2]
                    if baseline_native:
                        current_rule = {"sg": BASELINE_SG, "policy": BASELINE_POLICY}[baseline_native]
                        expected.setdefault(current_rule, {}).setdefault(path, []).append(line)
                controls[path] = {"phase": phase, "sha256": digest(payload), "candidate_hits": hints}
    return pins, controls, expected


def replay(cli, repo, output, base, head, selector):
    report_path = output / "report.json"
    report_path.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(output / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selector:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = selector
    result = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report_path],
        cwd=repo, env=env, capture_output=True, timeout=50,
    )
    assert report_path.is_file(), result.stderr.decode()
    assert result.returncode in (0, 1), result.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"]["head"] == head
    hits = {}
    other_findings = Counter()
    for finding in report["findings"]:
        location = finding["location"]
        rule = finding["source"].get("ruleId", "unknown")
        if rule not in (BASELINE_SG, BASELINE_POLICY, *RULE_KEYS):
            other_findings[rule] += 1
            continue
        hits.setdefault(rule, {}).setdefault(location["path"], []).append(location["range"]["startLine"])
    return {"selector": selector, "fixture_head": head, "analysis_coverage": report.get("analysisCoverage", []),
            "other_finding_counts": dict(sorted(other_findings.items())),
            "native_hits": {rule: {path: sorted(lines) for path, lines in matches.items()}
                            for rule, matches in hits.items()}}


def configure(repo, policy, scopes):
    content = {"artifactChecks": {"terraformPolicies": {policy: scopes}}}
    write(repo, ".autoreview/config.yaml", json.dumps(content).encode()+b"\n")


def baseline(cli, repo, output, base, expected):
    sg = expected[BASELINE_SG]
    current_sg = {**sg, **{path.replace("prod/", "dev/", 1): lines for path, lines in sg.items()}}
    policy = expected[BASELINE_POLICY]
    cases = []
    for label, scopes, selector in (
        ("all native rules and policy off", [], None),
        ("exact current SG rule and policy off", [], BASELINE_SG),
        ("exact shipped policy on matching subnet", [
            {"paths": [f"{CONTROL_PREFIX}**"], "resourceTypes": ["aws_subnet", *ACL_KINDS],
             "checks": ["subnetNoImplicitPublicIp"]},
        ], BASELINE_POLICY),
        ("exact shipped policy on ACL resources only", [
            {"paths": [f"{CONTROL_PREFIX}**"], "resourceTypes": ACL_KINDS,
             "checks": ["subnetNoImplicitPublicIp"]},
        ], BASELINE_POLICY),
    ):
        configure(repo, "awsNetworkRequirements", scopes)
        case = replay(cli, repo, output, base, commit(repo, label), selector)
        expectations = policy if label.endswith("matching subnet") else {}
        assert case["native_hits"].get(BASELINE_POLICY, {}) == expectations, (label, case)
        assert case["native_hits"].get(BASELINE_SG, {}) == current_sg, (label, case)
        assert not set(case["native_hits"]) & RULE_KEYS.keys(), (label, case)
        assert not case["analysis_coverage"], (label, case["analysis_coverage"])
        case["label"] = label
        cases.append(case)
    return cases


def candidate(cli, repo, output, base, controls):
    cases = []
    for rule, check in RULE_KEYS.items():
        expected = {path: details["candidate_hits"][rule] for path, details in controls.items()
                    if details["phase"] == "bounded" and rule in details["candidate_hits"]}
        path = f"{CONTROL_PREFIX}**"
        for name, scope, hits in (
            ("off", [], {}),
            ("matching path and kind", [{"paths": [path], "resourceTypes": ACL_KINDS, "checks": [check]}], expected),
            ("other path", [{"paths": ["unrelated/**"], "resourceTypes": ACL_KINDS, "checks": [check]}], {}),
            ("raw pinned fixture", [{"paths": ["pinned/**"], "resourceTypes": ACL_KINDS, "checks": [check]}], {}),
            ("unrelated kind", [{"paths": [path], "resourceTypes": ["aws_security_group"], "checks": [check]}], {}),
            ("inferred kinds", [{"paths": [path], "checks": [check]}], expected),
        ):
            label = f"candidate {check} {name}"
            configure(repo, CANDIDATE_POLICY, scope)
            case = replay(cli, repo, output, base, commit(repo, label), rule)
            assert case["native_hits"].get(rule, {}) == hits, (label, hits, case)
            assert not (set(case["native_hits"]) & (RULE_KEYS.keys() - {rule})), (label, case)
            assert not case["analysis_coverage"], (label, case["analysis_coverage"])
            case["label"] = label
            cases.append(case)
        configure(repo, CANDIDATE_POLICY, [{"paths": ["invalid["], "checks": [check]}])
        label = f"candidate {check} invalid glob"
        case = replay(cli, repo, output, base, commit(repo, label), rule)
        assert not case["native_hits"].get(rule), (label, case)
        assert [(item["reason"], item.get("rule")) for item in case["analysis_coverage"]] == [
            ("invalid_policy_glob", rule)
        ], (label, case)
        case["label"] = label
        cases.append(case)
    return cases


def snapshot_sibling_case(cli, output, *, candidate_present):
    repo = output / "snapshot-sibling"
    repo.mkdir()
    git(repo, "init", "-q")
    module = "standalone-associated-cross-file"
    prefix = f"{CONTROL_PREFIX}bounded/{module}"
    context, selected = (f"{prefix}/{name}" for name in ("network.tf", "rules.tf"))
    write(repo, context, CONTROLS[module]["network.tf"].encode())
    if candidate_present:
        configure(repo, CANDIDATE_POLICY, [{"paths": [selected], "resourceTypes": ACL_KINDS,
                                           "checks": [RULE_KEYS[WORLD_INGRESS]]}])
    else:
        configure(repo, "awsNetworkRequirements", [{"paths": [selected], "resourceTypes": ACL_KINDS,
                                                    "checks": ["subnetNoImplicitPublicIp"]}])
    base = commit(repo, "Association and subnet already in snapshot")
    rules = CONTROLS[module]["rules.tf"]
    write(repo, selected, rules.encode())
    head = commit(repo, "Only the new standalone NACL rule changes")
    selector = WORLD_INGRESS if candidate_present else BASELINE_POLICY
    case = replay(cli, repo, output, base, head, selector)
    line = next(index for index, value in enumerate(rules.splitlines(), 1) if "# expect" in value)
    expected = {selected: [line]} if candidate_present else {}
    assert case["native_hits"].get(selector, {}) == expected, case
    assert not case["analysis_coverage"], case
    case["label"] = "Only rule path changed, same-module association remains in snapshot"
    case["fixture_base"] = base
    case["unchanged_association_file"] = context
    return case


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("upstream", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("checkout", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--candidate", metavar="COMMIT")
    args = parser.parse_args()
    cli_sha = digest(args.cli.read_bytes())
    if not args.candidate:
        assert cli_sha == BASELINE_SHA
    assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == CHECKPOINT
    with tempfile.TemporaryDirectory(prefix="autoreview-aws-nacl-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        pins, controls, expected = stage(repo, args.upstream)
        if args.candidate:
            cases = candidate(args.cli, repo, output, base, controls)
        else:
            cases = baseline(args.cli, repo, output, base, expected)
        cases.append(snapshot_sibling_case(args.cli, output, candidate_present=bool(args.candidate)))
    receipt = {"source_checkpoint": CHECKPOINT, "cli_commit": args.candidate or CHECKPOINT,
               "cli_sha256": cli_sha, "semgrep_pin": PIN, "candidate_policy": CANDIDATE_POLICY,
               "candidate_rules": RULE_KEYS, "pins": pins, "controls": controls, "cases": cases}
    args.receipt.write_text(json.dumps(receipt, indent=2)+"\n")


if __name__ == "__main__":
    main()
