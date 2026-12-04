"""Replay current GCP Cloud SQL PostgreSQL numeric logging policy."""

from argparse import ArgumentParser
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CHECKPOINT = "feeafc82f4342e6e2a0e2f8ef70da1bc3dbc4bb2"
ARCHIVE_SHA = "6ccfda1ba2c493975b7fa61923dd2c7d50943698ea117bd04ad9169630e4a5b7"
NATIVE = "terraform-gcp-cloud-sql-postgres-flag-policy"
DURATION = "log_min_duration_statement"
TEMP_FILES = "log_temp_files"
PINS = {
    "gcp-postgresql-log-min-duration": (DURATION, "-1", [3], [45], 37),
    "gcp-postgresql-log-temp": (TEMP_FILES, "0", [3], [46, 89], 33),
}
STRICT_PATH = "controls/strict/main.tf"
DIAGNOSTIC_PATH = "controls/diagnostic/main.tf"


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


def write(root, path, content):
    destination = root / path
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(content)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def stage(root, upstream):
    pins, policies, expected = {}, [], set()
    numeric_required, numeric_forbidden = set(), set()
    for title, (flag, required, positive, clean, anchor) in PINS.items():
        stem = f"terraform/gcp/best-practice/{title}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        content = git(upstream, "show", f"{PIN}:{stem}.tf")
        assert re.search(rb"\bid:\s*" + title.encode() + rb"\s", definition)
        lines = content.decode().splitlines()
        markers = {kind: [i for i, line in enumerate(lines, 2) if line.strip() == f"# {kind}: {title}"]
                   for kind in ("ruleid", "ok")}
        assert markers == {"ruleid": positive, "ok": clean}, markers
        path = f"pinned/{title}.tf"
        write(root, path, content)
        policies.append({"paths": [path], "requiredValues": {flag: required}})
        expected.add((path, anchor, flag))
        pins[title] = {"upstream_path": stem + ".yaml", "raw_fixture_path": stem + ".tf",
                       "definition_sha256": sha(definition), "raw_fixture_sha256": sha(content),
                       "path": path, "markers": markers, "exact_native_anchor": anchor}
    controls = {}
    packet = Path(__file__).with_name("controls")
    for file in sorted(packet.rglob("*.tf")):
        path = f"controls/{file.relative_to(packet).as_posix()}"
        content = file.read_bytes()
        write(root, path, content)
        anchors = {}
        for line, text in enumerate(content.decode().splitlines(), 1):
            if "# audit: " in text:
                flags = [flag.strip() for flag in text.split("# audit: ", 1)[1].split(",")]
                assert set(flags) <= {DURATION, TEMP_FILES}
                expected.update((path, line, flag) for flag in flags)
                anchors[line] = flags
            if marker := re.search(r"# numeric-(required(?:-and-forbidden)?): ([a-z_]+)$", text):
                scope, flag = marker.groups()
                assert flag in (DURATION, TEMP_FILES)
                site = (path, line, flag)
                numeric_required.add(site)
                if scope == "required-and-forbidden":
                    numeric_forbidden.add(site)
        controls[path] = {"sha256": sha(content), "required_policy_anchors": anchors}
    unselected_path = "controls/unselected/main.tf"
    duplicate = (root / STRICT_PATH).read_bytes()
    write(root, unselected_path, duplicate)
    controls[unselected_path] = {"sha256": sha(duplicate), "identical_to": STRICT_PATH}
    policies += [
        {"paths": [STRICT_PATH], "requiredValues": {DURATION: "-1", TEMP_FILES: "0"}},
        {"paths": [DIAGNOSTIC_PATH], "requiredValues": {DURATION: "250", TEMP_FILES: "64"}},
    ]
    return pins, controls, policies, expected, numeric_required, numeric_forbidden


def run(cli, temp, root, base, label, policies, selector):
    config = {"artifactChecks": {"terraformPolicies": {"gcpPostgresDatabaseFlags": policies}}}
    write(root, ".autoreview/config.yaml", json.dumps(config).encode() + b"\n")
    head = commit(root, label)
    report_path = temp / "report.json"
    report_path.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(temp / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selector:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = NATIVE
    proc = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report_path],
        cwd=root, env=env, capture_output=True, timeout=22,
    )
    assert report_path.is_file() and proc.returncode in (0, 1), proc.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"]["head"] == head
    hits = []
    for finding in report["findings"]:
        if finding["source"].get("ruleId") == NATIVE:
            location = finding["location"]
            hits.append((location["path"], location["range"]["startLine"], location["snippet"]))
    assert not report.get("analysisCoverage"), report.get("analysisCoverage")
    return {"label": label, "fixture_head": head, "selector": NATIVE if selector else None,
            "policies": policies, "native_id": NATIVE, "hits": sorted(hits), "coverage": []}


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--candidate-sha", help="Verify integer normalization using this candidate CLI digest.")
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    with cli.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    assert digest == (args.candidate_sha or ARCHIVE_SHA)
    os.environ.update(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="maintenance.auto",
                      GIT_CONFIG_VALUE_0="false", GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    with tempfile.TemporaryDirectory(prefix="gcp-postgres-threshold-audit-") as directory:
        temp = Path(directory)
        root = temp / "fixture"
        root.mkdir()
        git(root, "init", "-q")
        base = commit(root, "Initial empty fixture")
        pins, controls, policies, expected, numeric_required, numeric_forbidden = stage(root, args.upstream)
        off = run(cli, temp, root, base, "No selected PostgreSQL policy", [], False)
        required = run(cli, temp, root, base, "Scoped exact required values", policies, True)
        forbidden = run(cli, temp, root, base, "Forbid the opposite sentinels", [
            {"paths": [STRICT_PATH], "forbiddenValues": {DURATION: ["0"], TEMP_FILES: ["-1"]}},
        ], True)
    receipt = {"source_checkpoint": CHECKPOINT, "cli_sha256": digest, "semgrep_pin": PIN,
               "candidate_mode": bool(args.candidate_sha),
               "numeric_expected": {"required": sorted(numeric_required), "forbidden": sorted(numeric_forbidden)},
               "pins": pins, "controls": controls, "cases": [off, required, forbidden]}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    assert not off["hits"], off
    opposite_sites = {(STRICT_PATH, 51, DURATION), (STRICT_PATH, 56, TEMP_FILES)}
    if args.candidate_sha:
        expected |= numeric_required
        opposite_sites |= numeric_forbidden
    assert set(required["hits"]) == expected, (required["hits"], sorted(expected))
    assert set(forbidden["hits"]) == opposite_sites, (forbidden["hits"], sorted(opposite_sites))


if __name__ == "__main__":
    main()
