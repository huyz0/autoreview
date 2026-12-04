"""Replay scoped registry CWE and exact engine option policies."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "azure-flexible-db"))
from replay import PIN, commit, git, write  # noqa: E402

CWE = "semgrep-config-disallowed-cwe"
OPTION = "semgrep-config-unapproved-option-key"
PINS = {
    "metadata-cwe-prohibited-or-discouraged": (CWE, [19], [9]),
    "metadata-incorrect-option": (OPTION, [35, 37], []),
}

HEADER = """rules:
  - id: example
    message: Review this occurrence.
    severity: INFO
    languages: [python]
    pattern: example($X)
"""
CONTROL = HEADER + """    metadata:
      cwe:
        - 'CWE-320: Key Management Errors'
        - 'CWE-257: Storing Passwords in a Recoverable Format'
        - 'CWE-3200: Another identifier'
        - 'CWE-20: Improper Input Validation'
    options:
      constant_propagation: true
      symbolic_propagation: true
      constant_propagation_extra: true
"""
EMPTY_ALLOW = HEADER + """    options:
      constant_propagation: false
"""
AMBIGUOUS = HEADER + """    metadata:
      cwe: 'CWE-320: Key Management Errors'
      cwe: 'CWE-257: Storing Passwords in a Recoverable Format'
    options:
      odd_option: true
      odd_option: false
"""
TAGGED = HEADER + """    metadata:
      cwe:
        - !custom 'CWE-320: Key Management Errors'
    options:
      !custom odd_option: true
"""
CONTROLS = {
    "scoped/mixed.yaml": (CONTROL, {CWE: [9, 12], OPTION: [16]}),
    "scoped/empty.yaml": (EMPTY_ALLOW, {OPTION: [8]}),
    "scoped/ambiguous.yaml": (AMBIGUOUS, {}),
    "scoped/tagged.yaml": (TAGGED, {}),
    "outside/mixed.yaml": (CONTROL, {}),
}


def stage(repo, upstream):
    pins, scopes, expected = {}, [], {}
    for name, (rule, positive, clean) in PINS.items():
        stem = f"yaml/semgrep/{name}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        fixture = git(upstream, "show", f"{PIN}:{stem}.test.yaml")
        path = f"pins/{name}.yaml"
        scope = {"paths": [path]}
        if rule == CWE:
            listed = re.search(rb"\.\*CWE-\(([0-9|]+)\):", definition)
            assert listed, name
            scope["disallowedCweIds"] = [int(value) for value in listed[1].split(b"|")]
        else:
            listed = re.search(rb"\(\?!([a-z_|]+)\)", definition)
            assert listed, name
            scope["allowedOptionKeys"] = sorted(set(listed[1].decode().split("|")))
        markers = tuple(
            [i + 2 for i, line in enumerate(fixture.decode().splitlines()) if f"{marker}: {name}" in line]
            for marker in ("ruleid", "ok")
        )
        assert markers == (positive, clean), (name, markers)
        write(repo, path, fixture)
        pins[path] = {
            "name": name, "source_sha256": hashlib.sha256(fixture).hexdigest(),
            "definition_sha256": hashlib.sha256(definition).hexdigest(),
            "positive": positive, "clean": clean, "registry_entries": len(listed[1].split(b"|")),
        }
        scopes.append(scope)
        expected[path] = {rule: positive}
    for path, (content, hits) in CONTROLS.items():
        write(repo, path, content.encode())
        if hits:
            expected[path] = hits
    scopes.extend([
        {"paths": ["scoped/mixed.yaml", "scoped/ambiguous.yaml", "scoped/tagged.yaml"],
         "disallowedCweIds": [320], "allowedOptionKeys": ["constant_propagation"]},
        {"paths": ["scoped/mixed.yaml"],
         "disallowedCweIds": [20], "allowedOptionKeys": ["symbolic_propagation"]},
        {"paths": ["scoped/empty.yaml"], "allowedOptionKeys": []},
    ])
    return pins, scopes, expected


def findings(cli, root, repo, base, head, label):
    report = root / f"{label}.json"
    env = dict(os.environ, XDG_CACHE_HOME=str(root / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    result = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=repo, env=env, capture_output=True, timeout=60,
    )
    assert report.is_file() and result.returncode in (0, 1), (label, result.stderr.decode())
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}, label
    assert not any(issue.get("rule") in {CWE, OPTION} for issue in data.get("analysisCoverage", []))
    result = {}
    for item in data["findings"]:
        rule = item["source"].get("ruleId")
        if rule in (CWE, OPTION):
            site = item["location"]
            result.setdefault(site["path"], {}).setdefault(rule, []).append(site["range"]["startLine"])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-semgrep-registry-") as directory:
        root = Path(directory)
        repo = root / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Initialize registry fixture repository")
        pins, scopes, expected = stage(repo, args.upstream.resolve())
        off = commit(repo, "Stage pinned and independent examples")
        observed_off = findings(args.cli.resolve(), root, repo, base, off, "off")
        assert observed_off == {}, observed_off
        config = {"artifactChecks": {"semgrepAuthoring": scopes}}
        write(repo, ".autoreview/config.yaml", (json.dumps(config) + "\n").encode())
        on = commit(repo, "Apply registry CWE and option policies")
        observed_on = findings(args.cli.resolve(), root, repo, base, on, "on")
        assert observed_on == expected, (observed_on, expected)
    receipt = {
        "upstream_commit": PIN,
        "fixtures": pins,
        "controls": {path: {"sha256": hashlib.sha256(source.encode()).hexdigest(), "expected": hits}
                     for path, (source, hits) in CONTROLS.items()},
        "policy_off": observed_off,
        "policy_on": observed_on,
    }
    args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(f"Verified {len(pins)} pinned Semgrep registry mappings and {len(CONTROLS)} independent controls")


if __name__ == "__main__":
    main()
