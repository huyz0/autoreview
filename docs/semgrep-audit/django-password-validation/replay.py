"""Replay the pinned Django password validation rule and local controls."""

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
PINS = {
    "unvalidated-password": "python/django/security/audit/unvalidated-password",
    "password-empty-string": "python/django/security/passwords/password-empty-string",
    "use-none-for-password-default": "python/django/security/passwords/use-none-for-password-default",
}
UNVALIDATED = "django-user-unvalidated-post-password"
EMPTY = "django-user-empty-password"
DEFAULT = "django-user-empty-password-default"
RULES = {"manager": UNVALIDATED, "setter": UNVALIDATED, "empty": EMPTY, "default": DEFAULT}
CONTROL = "controls/views.py"


def stage_fixtures(repo, upstream, env):
    pins = {}
    for rule, stem in PINS.items():
        definition = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
        fixture = git(upstream, env, "show", f"{PIN}:{stem}.py")
        assert re.search(rb"^\s*(?:- )?id: " + rule.encode() + rb"\s*$", definition, re.M)
        annotations = {"ruleid": [], "ok": []}
        for line, source in enumerate(fixture.decode().splitlines(), 1):
            if match := re.fullmatch(rf"\s*#\s*(ruleid|ok):\s*{rule}\s*", source):
                annotations[match[1]].append(line + 1)
        assert all(annotations.values()), annotations
        put(repo, f"pins/{rule}.py", fixture)
        pins[rule] = {
            "definition_sha256": sha256(definition).hexdigest(),
            "source_sha256": sha256(fixture).hexdigest(),
            "annotation_targets": annotations,
        }
    control = (HERE / "controls.py").read_bytes()
    put(repo, CONTROL, control)
    markers = {}
    for line, source in enumerate(control.decode().splitlines(), 1):
        if match := re.search(r"# (source|finding): ([a-z]+)$", source):
            kind, key = match.groups()
            markers.setdefault(key, {})[kind] = line
    assert set(markers) == set(RULES)
    expected = sorted(
        (RULES[key], CONTROL, marker["finding"], marker["source"])
        for key, marker in markers.items()
    )
    return pins, sha256(control).hexdigest(), expected


def replay(cli, repo, report, env, base, head, expected):
    env = dict(
        env,
        AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(set(RULES.values()))),
        XDG_CACHE_HOME=str(report.parent / "cache"),
    )
    proc = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head,
         "--expected-head", head, "--report-json", report],
        cwd=repo, env=env, capture_output=True, timeout=60,
    )
    assert report.is_file(), proc.stderr.decode()
    data = json.loads(report.read_bytes())
    assert proc.returncode == 0 and not data.get("analysisCoverage"), (
        data.get("analysisCoverage"), proc.stderr.decode()
    )
    assert data["target"]["commits"] == {"base": base, "head": head}

    found = []
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule not in RULES.values():
            continue
        primary = finding["location"]
        path, line = primary["path"], primary["range"]["startLine"]
        related = finding["relatedLocations"]
        assert all(location["path"] == path for location in related), (path, related)
        assert len(related) in {2, 4}, related
        evidence = related[-1 if rule == EMPTY else -2]["range"]["startLine"]
        found.append((rule, path, line, evidence))
    assert sorted(found) == expected, (found, expected)
    return [
        {"rule": rule, "path": path, "activation_line": line, "related_line": evidence}
        for rule, path, line, evidence in sorted(found)
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    env = safe_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-django-password-validation-") as directory:
        stage = Path(directory)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Django password validation fixtures for static analysis\n")
        base = commit(repo, env, "Empty fixture baseline")
        pins, control_sha, expected = stage_fixtures(repo, args.upstream, env)
        head = commit(repo, env, "Stage pinned and independent Django source")
        findings = replay(args.cli, repo, stage / "report.json", env, base, head, expected)
    print(json.dumps({
        "semgrep_pin": PIN,
        "cli_sha256": digest,
        "base": base,
        "head": head,
        "pins": pins,
        "controls_sha256": {CONTROL: control_sha},
        "findings": findings,
    }, indent=2))


if __name__ == "__main__":
    main()
