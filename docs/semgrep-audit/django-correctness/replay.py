"""Replay three Django fixture families against the frozen 5499f7c7 CLI."""

import argparse
import ast
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import COOKIE, FORM, PROBES, QUERY


CHECKPOINT = "5499f7c79e4be074144b8e606739da0668d94b33"
CLI_SHA256 = "c2143417497e9b32deae8d9923a6978a56db4a0af2082e74580c9a48f53cc568"
PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
UPSTREAM = {
    QUERY: "python/django/performance/upsell_earliest_latest",
    FORM: "python/django/security/django-using-request-post-after-is-valid",
    COOKIE: "python/django/security/audit/secure-cookies",
}
ORM = "django-queryset-nonexistent-len-method"
FLASK = "python-flask-cookie-security-flags"
PYRAMID = "python-pyramid-cookie-policy"
COMPARATORS = {ORM, FLASK, PYRAMID}
CONFIG = '''artifactChecks:
  pyramidCookies:
    - paths: ["controls/cookie*.py", "pinned/secure-cookies.py"]
      checks: [secure, httpOnly, sameSite]
'''


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, "-c", "user.name=Fixture Replay", "-c",
                           "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
                          check=True, capture_output=True).stdout


def put(repo, path, source):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source.encode() if isinstance(source, str) else source)


def commit(repo, description):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", description)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def stage(repo, upstream):
    inventory = {}
    for upstream_id, stem in UPSTREAM.items():
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        assert re.search(rf"^\s*- id: {re.escape(upstream_id)}\s*$", definition.decode(), re.MULTILINE)
        source = git(upstream, "show", f"{PIN}:{stem}.py")
        path = f"pinned/{Path(stem).name}.py"
        ast.parse(source, filename=path)
        put(repo, path, source)
        markers = {"ruleid": [], "ok": [], "informal_ok": []}
        for i, line in enumerate(source.decode().splitlines(), 1):
            match = re.fullmatch(rf"\s*#\s*(ruleid|ok):\s*{re.escape(upstream_id)}\s*", line, re.IGNORECASE)
            if match:
                markers[match[1].lower()].append(i + 1)
            elif re.fullmatch(r"\s*#\s*OK\s*", line, re.IGNORECASE):
                markers["informal_ok"].append(i + 1)
        inventory[upstream_id] = {"upstream_path": f"{stem}.yaml", "fixture_path": path, "markers": markers,
                                  "definition_sha256": hashlib.sha256(definition).hexdigest(),
                                  "fixture_sha256": hashlib.sha256(source).hexdigest()}
    control_lines = {}
    for upstream_id, path, disposition, source in PROBES:
        ast.parse(source, filename=path)
        lines = [i for i, line in enumerate(source.splitlines(), 1) if line.endswith("# target")]
        assert len(lines) == 1, path
        put(repo, path, source)
        control_lines[path] = {"upstream_id": upstream_id, "target_line": lines[0], "proposed_scope": disposition}
    return inventory, control_lines


def observe(cli, repo, output, base, head):
    report = output / "report.json"
    report.unlink(missing_ok=True)
    run = subprocess.run([cli, "diff", "--base", base, "--head", head, "--expected-head", head,
                          "--static-only", "--report-json", report], cwd=repo, capture_output=True,
                         env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache")))
    assert report.is_file(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == 0 or (run.returncode == 1 and coverage), run.stderr.decode()
    findings = []
    for item in data["findings"]:
        location = item["location"]
        findings.append([item["source"].get("ruleId") or "", location["path"],
                         location["range"]["startLine"], item["message"]])
    return {"exact_comparators": sorted(f for f in findings if f[0] in COMPARATORS),
            "all_findings": sorted(findings), "finding_counts": dict(Counter(f[0] for f in findings)),
            "coverage": coverage, "fixture_head": head}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--compare-baseline", type=Path)
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha256").hexdigest()
    assert digest == CLI_SHA256, digest
    with tempfile.TemporaryDirectory(prefix="autoreview-django-correctness-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        put(repo, "requirements.txt", "Django==5.2\n")
        put(repo, "templates/display.html", "<p>Ready</p>\n")
        base = commit(repo, "Fixture dependency and template")
        pinned, controls = stage(repo, args.upstream)
        head = commit(repo, "Django upstream and bound controls")
        runs = {"stock": observe(args.cli, repo, output, base, head)}
        put(repo, ".autoreview/config.yaml", CONFIG)
        policy = commit(repo, "Scope Pyramid cookie policy to the Django and comparator files")
        runs["pyramid_policy_on"] = observe(args.cli, repo, output, base, policy)
    assert not [item for item in runs["stock"]["exact_comparators"] if item[0] == PYRAMID]
    expected = controls["controls/cookie_pyramid_control.py"]["target_line"]
    assert [item[:3] for item in runs["pyramid_policy_on"]["exact_comparators"] if item[0] == PYRAMID] == [
        [PYRAMID, "controls/cookie_pyramid_control.py", expected]
    ] * 3, runs["pyramid_policy_on"]["exact_comparators"]
    if args.compare_baseline:
        previous = json.loads(args.compare_baseline.read_bytes())["runs"]
        for mode, run in runs.items():
            for key in ("all_findings", "coverage"):
                assert previous[mode][key] == run[key], (mode, key)
    print(json.dumps({"detector_commit": CHECKPOINT, "cli_sha256": digest, "semgrep_pin": PIN,
                      "native_mapping_ids": [], "comparator_rule_ids": sorted(COMPARATORS),
                      "pinned": pinned, "controls": controls, "runs": runs}, indent=2))


if __name__ == "__main__":
    main()
