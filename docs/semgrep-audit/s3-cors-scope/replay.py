"""Replay scoped S3 CORS declarations without invoking Terraform."""

from argparse import ArgumentParser
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
SOURCE_CHECKPOINT = "7caccda446f9b0ee4ffdc66176bff89306ab1809"
ARCHIVE_CHECKPOINT = "cf0ef153b2969573f8a5dec3d0dafcab19bda86e"
ARCHIVE_SHA = "4d7ed5a33a092d856559b7a2f068dd358729f081874681abeac6cba7d23e5998"
UPSTREAM = "terraform/lang/security/s3-cors-all-origins"
PIN_PATH = "pinned/legacy.tf"
RULE = "all-origins-allowed"
NATIVE = "terraform-aws-service-requirements"
CHECK = "s3RestrictedCorsOrigins"
CALIBRATION_PATH = "controls/calibration/owner.tf"
CALIBRATION_ID = "terraform-aws-s3-bucket-object-lock-required"
JSON_PATH = "controls/selected/writer.tf.json"
CALIBRATION = {"awsS3ObjectLock": [{"paths": [CALIBRATION_PATH], "resourceTypes": ["aws_s3_bucket"]}]}
CORS_SCOPES = [
    {"paths": [PIN_PATH, "controls/selected/inline.tf", "controls/selected/standalone.tf",
               "controls/approved/owner.tf", JSON_PATH],
     "resourceTypes": ["aws_s3_bucket", "aws_s3_bucket_cors_configuration"], "checks": [CHECK]},
    {"paths": ["controls/selected/bucket-only.tf"], "resourceTypes": ["aws_s3_bucket"], "checks": [CHECK]},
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


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(root, path, data):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def stage(root, upstream):
    definition = git(upstream, "show", f"{PIN}:{UPSTREAM}.yaml")
    raw = git(upstream, "show", f"{PIN}:{UPSTREAM}.tf")
    assert re.search(rb"\bid:\s*all-origins-allowed\s", definition)
    assert b'allowed_origins = ["*"]' in definition
    markers = {kind: [i for i, line in enumerate(raw.decode().splitlines(), 2)
                      if line.strip() == f"# {kind}: {RULE}"] for kind in ("ruleid", "ok")}
    assert markers == {"ruleid": [23], "ok": [9]}, markers
    write(root, PIN_PATH, raw)
    controls, expected = {}, {(PIN_PATH, 23), (JSON_PATH, 9)}
    fixture_path = Path(__file__).with_name("controls")
    for file in sorted(fixture_path.rglob("*")):
        if not file.is_file():
            continue
        data = file.read_bytes()
        path = f"controls/{file.relative_to(fixture_path).as_posix()}"
        write(root, path, data)
        anchors = []
        for line, content in enumerate(data.decode().splitlines(), 2):
            if match := re.search(r"# audit: (hit|clean) ([a-z-]+)$", content):
                kind, label = match.groups()
                anchors.append({"kind": kind, "label": label, "line": line})
                if kind == "hit":
                    expected.add((path, line))
        controls[path] = {"sha256": sha(data), "anchors": anchors}
    controls[JSON_PATH]["anchors"].append({"kind": "hit", "label": "json-literal-cors-rule", "line": 9})
    controls[CALIBRATION_PATH]["anchors"].append({"kind": "calibration", "label": CALIBRATION_ID, "line": 3})
    pin = {"upstream_path": f"{UPSTREAM}.yaml", "fixture_path": f"{UPSTREAM}.tf",
           "definition_sha256": sha(definition), "fixture_sha256": sha(raw),
           "positive_and_clean_anchors": markers, "replay_path": PIN_PATH}
    return pin, controls, expected


def scan(cli, temp, root, base, label, policies, selector):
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
        cwd=root, env=env, capture_output=True, timeout=24,
    )
    summary = {"label": label, "fixture_head": head, "selector": selector, "policies": policies,
               "exit": proc.returncode, "report_written": report_path.is_file()}
    if not summary["report_written"]:
        return summary | {"diagnostic": proc.stderr.decode()}
    assert proc.returncode in (0, 1), proc.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"] == {"base": base, "head": head}
    findings = [(item["source"].get("ruleId"), item["location"]["path"],
                 item["location"]["range"]["startLine"], item["location"].get("snippet"))
                for item in report["findings"]]
    return summary | {"findings": sorted(findings), "coverage": report.get("analysisCoverage", [])}


def verify(case, object_lock, wildcard):
    assert case["report_written"] and not case["coverage"], case
    findings = case["findings"]
    assert not any(rule == RULE for rule, _, _, _ in findings), case
    assert {(path, line) for rule, path, line, _ in findings if rule == NATIVE} == wildcard, case
    assert {(path, line) for rule, path, line, _ in findings if rule == CALIBRATION_ID} == object_lock, case


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--candidate-sha")
    parser.add_argument("--candidate-commit")
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    with cli.open("rb") as archive:
        digest = hashlib.file_digest(archive, "sha256").hexdigest()
    assert digest == (args.candidate_sha or ARCHIVE_SHA)
    if args.candidate_commit:
        assert args.candidate_sha and re.fullmatch(r"[0-9a-f]{40}", args.candidate_commit)
    os.environ.update(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="maintenance.auto",
                      GIT_CONFIG_VALUE_0="false", GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    with tempfile.TemporaryDirectory(prefix="s3-cors-policy-audit-") as directory:
        temp = Path(directory)
        root = temp / "fixture"
        root.mkdir()
        git(root, "init", "-q")
        base = commit(root, "Initial empty fixture")
        pin, controls, expected = stage(root, args.upstream)
        selectors = [NATIVE, CALIBRATION_ID, RULE]
        off = scan(cli, temp, root, base, "No scoped policy", {}, None)
        calibration = scan(cli, temp, root, base, "Existing Object Lock policy only", CALIBRATION, selectors)
        selected = scan(cli, temp, root, base, "CORS declaration path and type scopes",
                        CALIBRATION | {"awsServiceRequirements": CORS_SCOPES}, selectors)
    receipt = {"source_checkpoint": SOURCE_CHECKPOINT, "archive_checkpoint": ARCHIVE_CHECKPOINT,
               "candidate_commit": args.candidate_commit,
               "cli_sha256": digest, "semgrep_pin": PIN, "candidate_mode": bool(args.candidate_sha),
               "pin": pin, "controls": controls, "candidate_sites": sorted(expected),
               "cases": [off, calibration, selected]}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    verify(off, set(), set())
    verify(calibration, {(CALIBRATION_PATH, 3)}, set())
    if args.candidate_sha:
        verify(selected, {(CALIBRATION_PATH, 3)}, expected)
    else:
        assert not selected["report_written"] and f"unknown variant `{CHECK}`" in selected["diagnostic"], selected


if __name__ == "__main__":
    main()
