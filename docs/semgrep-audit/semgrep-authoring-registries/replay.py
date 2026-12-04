"""Static replay of Semgrep engine-option and Registry CWE boundaries."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
FIXTURE_BASE = "7a34c1df11cf95b316ec3646f3f19d2473d4cda2"
ARCHIVE = "1ee5973ce1f1e25e0c1a858b6a289de76ea7bf9b"
ARCHIVE_SHA256 = "caae90a35b578397c342d951550b3f213ec55a5431af0380c5248c5849bb714b"
PINS = ("metadata-cwe-prohibited-or-discouraged", "metadata-incorrect-option")
REGISTRY = "semgrep-config-registry-metadata"
INTERFILE = "semgrep-config-interfile-under-metadata"
RULES = (REGISTRY, INTERFILE)
METADATA_PATH = "rules/cwe-policy.yaml"
UNSCOPED_PATH = "examples/unscoped-metadata.yaml"
CONTROLS = {
    METADATA_PATH: """rules:
  - id: cwe-mapping-candidates
    message: Review the mapping for this placeholder API.
    severity: WARNING
    languages: [python]
    pattern: review_marker($X)
    metadata:
      category: security
      cwe:
        - "CWE-320: Key Management Errors"
        - "CWE-20: Improper Input Validation"
        - "CWE-257: Storing Passwords in a Recoverable Format"
  - id: format-calibration
    message: Review the mapping for this placeholder API.
    severity: WARNING
    languages: [python]
    pattern: review_marker($X)
    metadata:
      category: security
      cwe:
        - "cwe-20: lowercase identifier"
        - "CWE-79"
        - "CWE-79: Improper Neutralization of Input During Web Page Generation"
  - id: non-security-metadata
    message: Document a taxonomy example.
    severity: INFO
    languages: [python]
    pattern: review_marker($X)
    metadata:
      category: best-practice
      cwe: "CWE-320: Key Management Errors"
""",
    "rules/engine-options.yaml": """rules:
  - id: older-edition
    message: Review the matching configuration.
    severity: INFO
    languages: [python]
    pattern: review_marker($X)
    max-version: "1.100.0"
    options:
      constant_propagation: true
      constant_propagation_typo: true
      strict_mvar_name_binding: true
      value: 2
  - id: newer-edition
    message: Review the matching configuration.
    severity: INFO
    languages: [python]
    pattern: review_marker($X)
    min-version: "1.150.0"
    max-version: "1.150.0"
    options:
      constant_propagation: true
      strict_mvar_name_binding: true
  - id: typed-option
    message: Review the matching configuration.
    severity: INFO
    languages: [python]
    pattern: review_marker($X)
    options:
      constant_propagation: "true"
  - id: unrelated-metadatum
    message: Review the matching configuration.
    severity: INFO
    languages: [python]
    pattern: review_marker($X)
    metadata:
      options:
        constant_propagation_typo: dashboard-only
  - id: correct-interfile-namespace
    message: Review the matching configuration.
    severity: INFO
    languages: [python]
    pattern: review_marker($X)
    options:
      interfile: true
  - id: misplaced-interfile-calibration
    message: Review the matching configuration.
    severity: INFO
    languages: [python]
    pattern: review_marker($X)
    metadata:
      interfile: true
    options:
      constant_propagation: true
""",
    "examples/nonrule.yaml": """service:
  metadata:
    cwe: "CWE-320: Key Management Errors"
  options:
    value: 2
""",
}
OPTION_KEYS = (
    "constant_propagation",
    "constant_propagation_typo",
    "strict_mvar_name_binding",
    "taint_propagation",
    "value",
)


def git(repo, env, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "maintenance.auto=false", "-c", "gc.auto=0",
         "-c", "user.name=Fixture Replay", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        env=env, capture_output=True, check=True, timeout=15,
    ).stdout


def put(repo, path, source):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source)


def commit(repo, env, title):
    git(repo, env, "add", "--all")
    git(repo, env, "commit", "-qm", title)
    return git(repo, env, "rev-parse", "HEAD").decode().strip()


def stage(repo, env, upstream):
    files = {path: source.encode() for path, source in CONTROLS.items()}
    files[UNSCOPED_PATH] = files[METADATA_PATH]
    pins = {}
    regex_probe = {}
    for rule in PINS:
        stem = f"yaml/semgrep/{rule}"
        definition = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, env, "show", f"{PIN}:{stem}.test.yaml")
        assert re.search(rb"^\s*- id: " + rule.encode() + rb"\s*$", definition, re.M)
        path = f"pins/{rule}.yaml"
        files[path] = source
        markers = {"ruleid": [], "ok": []}
        for line, value in enumerate(source.decode().splitlines(), 1):
            if match := re.fullmatch(rf"\s*#\s*(ruleid|ok):\s*{rule}\s*", value):
                markers[match[1]].append(line + 1)
        pins[rule] = {"definition": f"{stem}.yaml", "source": f"{stem}.test.yaml",
                      "fixture": path, "definition_sha256": sha256(definition).hexdigest(),
                      "markers": markers}
        if rule == "metadata-incorrect-option":
            assert source.count(b"    patterns:") == 1
            files["adapted/metadata-incorrect-option-with-pattern.yaml"] = source.replace(
                b"    patterns:", b"    pattern: review_marker($X)"
            )
            expression = re.search(r"^\s*(\(\?![^\r\n]+)\s*$",
                                   definition.decode(), re.M)
            assert expression
            regex_probe = {key: bool(re.match(expression[1], key)) for key in OPTION_KEYS}
    registry_schema = git(upstream, env, "show", f"{PIN}:metadata-schema.yaml.schm")
    assert rb"pattern: ^CWE-\d+.*" in registry_schema
    for path, data in files.items():
        put(repo, path, data)
    policy_source = {"path": "metadata-schema.yaml.schm", "sha256": sha256(registry_schema).hexdigest()}
    return pins, regex_probe, policy_source, {path: sha256(files[path]).hexdigest() for path in sorted(files)}


def observe(cli, repo, report, env, base, head):
    process = subprocess.run(
        [cli, "diff", "--static-only", "--changed-lines", "--aspects", "correctness",
         "--base", base, "--head", head, "--expected-head", head, "--report-json", report],
        cwd=repo, env=dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(RULES)),
                           XDG_CACHE_HOME=str(report.parent / "cache")),
        capture_output=True, timeout=40,
    )
    assert report.is_file(), process.stderr.decode()
    result = json.loads(report.read_bytes())
    assert result["target"]["commits"] == {"base": base, "head": head}
    coverage = result.get("analysisCoverage", [])
    assert process.returncode == 0 and not coverage, (coverage, process.stderr.decode())
    hits = []
    for finding in result["findings"]:
        rule = finding["source"].get("ruleId")
        if rule not in RULES:
            continue
        primary = finding["location"]
        related = sorted([loc["path"], loc["range"]["startLine"]]
                         for loc in finding.get("relatedLocations") or [])
        hits.append([rule, primary["path"], primary["range"]["startLine"], related])
    return {"exact_findings": sorted(hits), "analysis_coverage": coverage}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda name: Path(name).resolve(strict=True))
    parser.add_argument("upstream", type=lambda name: Path(name).resolve(strict=True))
    parser.add_argument("--expected", type=Path)
    args = parser.parse_args()
    with args.cli.open("rb") as file:
        checksum = file_digest(file, "sha256").hexdigest()
    assert checksum == ARCHIVE_SHA256, checksum
    env = dict(os.environ, GIT_CONFIG_COUNT="2",
               GIT_CONFIG_KEY_0="maintenance.auto", GIT_CONFIG_VALUE_0="false",
               GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    with tempfile.TemporaryDirectory(prefix="autoreview-semgrep-authoring-registries-") as folder:
        stage_dir = Path(folder)
        repo = stage_dir / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", b"Static Semgrep authoring verification\n")
        base = commit(repo, env, "Prepare Semgrep authoring baseline")
        pins, regex_probe, policy_source, hashes = stage(repo, env, args.upstream)
        head = commit(repo, env, "Stage raw and authored Semgrep configuration")
        off = observe(args.cli, repo, stage_dir / "off.json", env, base, head)
        selected_paths = [METADATA_PATH, f"pins/{PINS[0]}.yaml"]
        config = {"artifactChecks": {"semgrepAuthoring": [
            {"paths": selected_paths, "checks": ["cweFormat"]}
        ]}}
        put(repo, ".autoreview/config.yaml", json.dumps(config).encode())
        head = commit(repo, env, "Select repository-scoped CWE format validation")
        on = observe(args.cli, repo, stage_dir / "on.json", env, base, head)
    receipt = {"archive_commit": ARCHIVE, "archive_sha256": checksum, "fixture_base": FIXTURE_BASE,
               "semgrep_pin": PIN, "pins": pins, "source_sha256": hashes,
               "pinned_registry_metadata_schema": policy_source,
               "pinned_option_regex_matches": regex_probe, "unscoped": off, "cwe_format_on": on}
    if args.expected:
        expected = json.loads(args.expected.read_bytes())
        assert receipt == expected, {"expected": expected, "actual": receipt}
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
