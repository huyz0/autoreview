"""Replay Django HTML email rules with independent positive and clean controls."""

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
PINS = ("xss-html-email-body", "xss-send-mail-html-message")
RULE = "django-mail-unescaped-request-html"
CONTROL = "controls/mail_views.py"


def fixtures(repo, upstream, env):
    pins = {}
    for rule in PINS:
        stem = f"python/django/security/injection/email/{rule}"
        definition = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
        fixture = git(upstream, env, "show", f"{PIN}:{stem}.py")
        assert re.search(rb"^\s*(?:- )?id: " + rule.encode() + rb"\s*$", definition, re.M)
        markers = {"ruleid": [], "ok": []}
        for n, line in enumerate(fixture.decode().splitlines(), 1):
            if match := re.fullmatch(rf"\s*#\s*(ruleid|ok):\s*{rule}\s*", line):
                markers[match[1]].append(n + 1)
        assert all(markers.values()), markers
        put(repo, f"pins/{rule}.py", fixture)
        pins[rule] = {
            "definition_sha256": sha256(definition).hexdigest(),
            "source_sha256": sha256(fixture).hexdigest(),
            "annotation_targets": markers,
        }
    control = (HERE / "controls.py").read_bytes()
    put(repo, CONTROL, control)
    marks = {}
    for n, line in enumerate(control.decode().splitlines(), 1):
        if match := re.search(r"# (source|finding|mode): (function|object)$", line):
            kind, key = match.groups()
            marks.setdefault(key, {})[kind] = n
    assert set(marks) == {"function", "object"}
    expected = sorted(
        (CONTROL, marker["finding"], tuple(marker[key] for key in ("source", "mode") if key in marker))
        for marker in marks.values()
    )
    return pins, sha256(control).hexdigest(), expected


def replay(cli, repo, report, env, base, head, expected):
    env = dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=RULE, XDG_CACHE_HOME=str(report.parent / "cache"))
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
        if finding["source"].get("ruleId") != RULE:
            continue
        primary = finding["location"]
        related = finding["relatedLocations"]
        assert all(part["path"] == primary["path"] for part in related)
        found.append((
            primary["path"], primary["range"]["startLine"],
            tuple(part["range"]["startLine"] for part in related),
        ))
    assert sorted(found) == expected, (found, expected)
    return [
        {"rule": RULE, "path": path, "send_line": line, "related_lines": related}
        for path, line, related in sorted(found)
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    env = safe_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-django-mail-html-") as directory:
        stage = Path(directory)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Static Django email fixtures\n")
        base = commit(repo, env, "Empty fixture baseline")
        pins, control_hash, expected = fixtures(repo, args.upstream, env)
        head = commit(repo, env, "Stage pinned and independent email fixtures")
        findings = replay(args.cli, repo, stage / "report.json", env, base, head, expected)
    print(json.dumps({
        "semgrep_pin": PIN,
        "cli_sha256": digest,
        "base": base,
        "head": head,
        "pins": pins,
        "controls_sha256": {CONTROL: control_hash},
        "findings": findings,
    }, indent=2))


if __name__ == "__main__":
    main()
