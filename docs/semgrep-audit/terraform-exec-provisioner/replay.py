"""Compare Terraform exec provisioner policy fixtures without running Terraform."""

from argparse import ArgumentParser
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CHECKPOINT = "734771a886cc141dc84ccac5d4f0ee25d8a58fad"
ARCHIVE_SHA = "20d66ef59d95c131200976986149938207db5389d39d69b4114673f6fde78552"
UPSTREAM = "terraform/aws/security/aws-provisioner-exec"
RULE = "aws-provisioner-exec"
CANDIDATE = "terraform-exec-provisioner-disallowed"
IMDS = "terraform-aws-ec2-optional-imds-token"
RDS = "terraform-aws-rds-multi-az-required"
PIN_PATH = "pinned/structural.tf"
RDS_PATH = "controls/selected/root/calibration.tf"
POLICY = "execProvisioners"
RDS_SCOPE = {"awsRdsMultiAz": [RDS_PATH]}
EXEC_SCOPES = [
    {"paths": ["controls/selected/root/**", "controls/selected/json/**", "pinned/**"],
     "resourceTypes": ["aws_instance"], "checks": ["localExec", "remoteExec"]},
    {"paths": ["controls/selected/local-only/**", "controls/modules/enforced/**"],
     "resourceTypes": ["aws_instance"], "checks": ["localExec"]},
]


def git(path, *args):
    return subprocess.check_output(
        ["git", "-C", path, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def commit(path, title):
    git(path, "add", "--all")
    git(path, "commit", "--allow-empty", "-qm", title)
    return git(path, "rev-parse", "HEAD").decode().strip()


def write(root, path, data):
    destination = root / path
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def stage(root, upstream):
    definition = git(upstream, "show", f"{PIN}:{UPSTREAM}.yaml")
    source = git(upstream, "show", f"{PIN}:{UPSTREAM}.tf")
    assert re.search(rb"\bid:\s*aws-provisioner-exec\s", definition)
    lines = source.splitlines(keepends=True)
    annotated = [i + 1 for i, line in enumerate(lines, 1) if line.strip() == b"# ruleid: aws-provisioner-exec"]
    assert annotated == [9]
    assert lines[8].strip() == b'provisioner "remote-exec" {'
    assert lines[9].strip() == b"inline = ["
    # The original command literals must never enter the replay checkout.
    lines[10:12] = [b'      "echo fixture-marker",\n', b'      "echo fixture-marker"\n']
    structural = b"".join(lines)
    assert len(lines) == len(source.splitlines())
    assert b"curl " not in structural
    write(root, PIN_PATH, structural)

    controls, expected = {}, {(PIN_PATH, 9)}
    fixture_path = Path(__file__).with_name("controls")
    for file in sorted(fixture_path.rglob("*")):
        if not file.is_file():
            continue
        data = file.read_bytes()
        path = f"controls/{file.relative_to(fixture_path).as_posix()}"
        write(root, path, data)
        anchors = []
        for line, content in enumerate(data.decode().splitlines(), 2):
            if match := re.search(r"# audit: (positive|clean) ([a-z-]+)", content):
                kind, name = match.groups()
                anchors.append({"kind": kind, "name": name, "line": line})
                if kind == "positive":
                    expected.add((path, line))
        controls[path] = {"sha256": sha(data), "anchors": anchors}
    json_path = "controls/selected/json/main.tf.json"
    controls[json_path]["json_provisioner_anchors"] = {
        "local-exec": 9, "file": 10, "remote-exec": 11,
    }
    expected.update({(json_path, 9), (json_path, 11)})
    pin = {"upstream_path": f"{UPSTREAM}.yaml", "raw_fixture_path": f"{UPSTREAM}.tf",
           "upstream_id": RULE, "definition_sha256": sha(definition), "raw_fixture_sha256": sha(source),
           "structural_fixture_sha256": sha(structural), "sanitized_command_lines": [11, 12],
           "positive_lines": annotated, "replay_path": PIN_PATH}
    return pin, controls, expected


def run(cli, temp, root, base, label, policies, selector=None):
    config = {"artifactChecks": {"terraformPolicies": policies}}
    write(root, ".autoreview/config.yaml", json.dumps(config).encode() + b"\n")
    head = commit(root, label)
    report_path = temp / "report.json"
    report_path.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(temp / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selector:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = ",".join(selector)
    proc = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report_path],
        cwd=root, env=env, capture_output=True, timeout=25,
    )
    summary = {"label": label, "fixture_head": head, "selectors": selector, "policy": policies,
               "cli_exit": proc.returncode, "report_written": report_path.is_file()}
    if not summary["report_written"]:
        return summary | {"diagnostic": proc.stderr.decode()}
    assert proc.returncode in (0, 1), proc.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"] == {"base": base, "head": head}
    findings = [(finding["source"].get("ruleId"), finding["location"]["path"],
                 finding["location"]["range"]["startLine"]) for finding in report["findings"]]
    return summary | {"exact_findings": sorted(findings), "analysis_coverage": report.get("analysisCoverage", [])}


def validate(case, rds, provisioners):
    assert case["report_written"], case
    sites = case["exact_findings"]
    assert not any(rule == RULE for rule, _, _ in sites), case
    assert sorted((path, line) for rule, path, line in sites if rule == CANDIDATE) == sorted(provisioners), case
    assert {(path, line) for rule, path, line in sites if rule == IMDS} == {(PIN_PATH, 32), (PIN_PATH, 64)}, case
    assert {(path, line) for rule, path, line in sites if rule == RDS} == ({(RDS_PATH, 8)} if rds else set()), case
    assert not case["analysis_coverage"], case


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--candidate-sha")
    parser.add_argument("--candidate-commit")
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    with cli.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    assert digest == (args.candidate_sha or ARCHIVE_SHA)
    os.environ.update(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="maintenance.auto",
                      GIT_CONFIG_VALUE_0="false", GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    with tempfile.TemporaryDirectory(prefix="terraform-provisioner-audit-") as directory:
        temp = Path(directory)
        root = temp / "fixture"
        root.mkdir()
        git(root, "init", "-q")
        base = commit(root, "Initial empty fixture")
        pin, controls, expected = stage(root, args.upstream)
        selectors = [RULE, CANDIDATE, IMDS, RDS]
        off = run(cli, temp, root, base, "No opt-in policies", {})
        calibration = run(cli, temp, root, base, "Existing RDS policy only", RDS_SCOPE, selectors)
        proposed = run(cli, temp, root, base, "Proposed exec policy scope", RDS_SCOPE | {POLICY: EXEC_SCOPES},
                       selectors)
        validate(off, False, set())
        validate(calibration, True, set())
        if args.candidate_sha:
            validate(proposed, True, expected)
        else:
            assert not proposed["report_written"] and f"unknown field `{POLICY}`" in proposed["diagnostic"], proposed
    args.receipt.write_text(json.dumps({
        "source_checkpoint": args.candidate_commit or CHECKPOINT,
        "cli_sha256": digest, "semgrep_pin": PIN,
        "pin": pin, "controls": controls, "expected_candidate_sites": sorted(expected),
        "cases": [off, calibration, proposed],
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
