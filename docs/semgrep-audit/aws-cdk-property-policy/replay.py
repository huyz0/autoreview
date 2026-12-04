"""Replay AWS CDK property policies under enabled, disabled, and excluded scopes."""

import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.parent / "express-session-cookie-policy/replay.py"))
git, put, commit, safe_environment = (
    shared[name] for name in ("git", "put", "commit", "safe_environment")
)
PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
BUCKET = "aws-cdk-s3-explicit-encryption-required"
BADGE = "aws-cdk-codebuild-badge-disallowed"
RULES = {BUCKET, BADGE}
PINS = (
    ("audit/awscdk-bucket-encryption", BUCKET),
    ("awscdk-codebuild-project-public", BADGE),
)
CONTROL = "selected/controls.ts"
POLICY = {
    "artifactChecks": {
        "awsCdkBucketExplicitEncryptionPaths": ["pinned/awscdk-bucket-encryption.ts", CONTROL],
        "awsCdkCodebuildNoBadgePaths": ["pinned/awscdk-codebuild-project-public.ts", CONTROL],
    }
}


def fixtures(repo, upstream, env):
    expected = []
    pins = {}
    for relative, native in PINS:
        upstream_path = f"typescript/aws-cdk/security/{relative}"
        name = relative.split("/")[-1]
        definition = git(upstream, env, "show", f"{PIN}:{upstream_path}.yml")
        source = git(upstream, env, "show", f"{PIN}:{upstream_path}.ts")
        assert re.search(rb"^\s*(?:- )?id: " + name.encode() + rb"\s*$", definition, re.M)
        path = f"pinned/{name}.ts"
        put(repo, path, source)
        lines = source.decode().splitlines()
        markers = {"ruleid": [], "ok": []}
        unmapped = []
        for number, line in enumerate(lines, 1):
            if not (match := re.fullmatch(rf"\s*//\s*(ruleid|ok):\s*{name}\s*", line)):
                continue
            target = number + 1
            markers[match[1]].append(target)
            if match[1] != "ruleid":
                continue
            if native == BADGE:
                assert lines[target].strip() == "badge: true", lines[target]
                expected.append((native, path, target + 1))
            elif "UNMANAGED" in lines[target]:
                unmapped.append(target)
            else:
                expected.append((native, path, target))
        assert all(markers.values()), markers
        pins[name] = {
            "definition_sha256": sha256(definition).hexdigest(),
            "source_sha256": sha256(source).hexdigest(),
            "annotation_targets": markers,
            "unmapped_nonstock_enum_targets": unmapped,
        }
    control = (HERE / "controls.ts").read_bytes()
    put(repo, CONTROL, control)
    put(repo, "excluded/controls.ts", control)
    for number, line in enumerate(control.decode().splitlines(), 1):
        if match := re.search(r"// finding: (bucket|badge)$", line):
            expected.append((BUCKET if match[1] == "bucket" else BADGE, CONTROL, number))
    return pins, sha256(control).hexdigest(), sorted(expected)


def observe(cli, repo, report, env, base, head, expected):
    env = dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(RULES)),
               XDG_CACHE_HOME=str(report.parent / "cache"))
    result = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
         "--report-json", report],
        cwd=repo, env=env, capture_output=True, timeout=60,
    )
    assert report.is_file(), result.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}
    coverage = data.get("analysisCoverage", [])
    if coverage:
        assert result.returncode == 1 and all(
            issue["analyzer"] == "call-sequence"
            and issue["rule"] == "typescript-factory-promise-unobserved"
            and issue["reason"] == "typed_promise_source_unavailable"
            for issue in coverage
        ), (coverage, result.stderr.decode())
    else:
        assert result.returncode == 0, result.stderr.decode()
    findings = []
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in RULES:
            location = finding["location"]
            findings.append((rule, location["path"], location["range"]["startLine"]))
    assert sorted(findings) == expected, (sorted(findings), expected)
    return {"base": base, "head": head, "findings": sorted(findings), "analysis_coverage": coverage}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    env = safe_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-aws-cdk-policy-") as directory:
        stage = Path(directory)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Static AWS CDK fixtures\n")
        base = commit(repo, env, "Empty fixture baseline")
        pins, control_hash, expected = fixtures(repo, args.upstream, env)
        off = commit(repo, env, "Stage pinned inputs and controls")
        policy_off = observe(args.cli, repo, stage / "off.json", env, base, off, [])
        put(repo, ".autoreview/config.yaml", json.dumps(POLICY) + "\n")
        on = commit(repo, env, "Select bucket encryption and build badge scopes")
        policy_on = observe(args.cli, repo, stage / "on.json", env, base, on, expected)
    print(json.dumps({
        "semgrep_pin": PIN,
        "cli_sha256": digest,
        "pins": pins,
        "controls_sha256": control_hash,
        "policy_off": policy_off,
        "policy_on": policy_on,
    }, indent=2))


if __name__ == "__main__":
    main()
