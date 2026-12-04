"""Replay the pinned Python and JavaScript provider refusal rules."""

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
LANGUAGES = {"python": ("py", "python", "#"), "javascript": ("js", "node", "//")}
PROVIDERS = ("anthropic", "openai")


def native_rule(platform, provider):
    return f"{platform}-{provider}-parse-without-refusal-check"


def fixtures(repo, upstream, env):
    pins, controls, expected = {}, {}, []
    for language, (extension, platform, comment) in LANGUAGES.items():
        control_path = f"controls/{language}.{extension}"
        control = (HERE / f"{language}.{extension}").read_bytes()
        put(repo, control_path, control)
        controls[control_path] = sha256(control).hexdigest()
        for provider in PROVIDERS:
            package = f"{provider}-missing-refusal-check"
            label = f"{package}-{language}"
            stem = f"ai/ai-best-practices/{package}/{label}"
            definition = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
            fixture = git(upstream, env, "show", f"{PIN}:{stem}.{extension}")
            assert re.search(rb"^\s*(?:- )?id: " + label.encode() + rb"\s*$", definition, re.M)
            markers = {"ruleid": [], "ok": []}
            for line, src in enumerate(fixture.decode().splitlines(), 1):
                match = re.fullmatch(rf"\s*{comment}\s*(ruleid|ok):\s*{label}\s*", src)
                if match:
                    markers[match[1]].append(line + 1)
            assert markers["ruleid"] and markers["ok"], (label, markers)
            put(repo, f"pins/{label}.{extension}", fixture)
            pins[label] = {
                "definition_sha256": sha256(definition).hexdigest(),
                "source_sha256": sha256(fixture).hexdigest(),
                "annotation_targets": markers,
            }
            native = native_rule(platform, provider)
            markers = {}
            for kind in ("finding", "request"):
                lines = [
                    i
                    for i, line in enumerate(control.decode().splitlines(), 1)
                    if line.endswith(f"{comment} {kind}: {provider}")
                ]
                assert len(lines) == 1, (control_path, provider, kind, lines)
                markers[kind] = lines[0]
            expected.append((native, control_path, markers["finding"], markers["request"]))
    return pins, controls, expected


def run(cli, repo, report, env, base, head, expected):
    rules = {rule for rule, *_ in expected}
    env = dict(
        env,
        AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(rules)),
        XDG_CACHE_HOME=str(report.parent / "cache"),
    )
    proc = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head,
         "--expected-head", head, "--report-json", report],
        cwd=repo,
        env=env,
        capture_output=True,
        timeout=60,
    )
    assert report.is_file(), proc.stderr.decode()
    data = json.loads(report.read_bytes())
    assert proc.returncode == 0 and not data.get("analysisCoverage"), (
        data.get("analysisCoverage"), proc.stderr.decode()
    )
    assert data["target"]["commits"] == {"base": base, "head": head}
    evidence = []
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule not in rules:
            continue
        primary = finding["location"]
        path, line = primary["path"], primary["range"]["startLine"]
        related = finding.get("relatedLocations", [])
        assert len(related) == 1 and related[0]["path"] == path, (rule, path, line, related)
        evidence.append((rule, path, line, related[0]["range"]["startLine"]))
    assert sorted(evidence) == sorted(expected), (evidence, expected)
    return [
        {"rule": rule, "path": path, "line": line, "request_line": request}
        for rule, path, line, request in sorted(evidence)
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    env = safe_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-ai-refusal-") as folder:
        stage = Path(folder)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Static AI provider refusal fixtures\n")
        base = commit(repo, env, "Empty fixture baseline")
        pins, controls, expected = fixtures(repo, args.upstream, env)
        head = commit(repo, env, "Stage pinned refusal fixtures and controls")
        findings = run(args.cli, repo, stage / "report.json", env, base, head, expected)
    print(json.dumps({
        "semgrep_pin": PIN,
        "cli_sha256": digest,
        "base": base,
        "head": head,
        "pins": pins,
        "controls_sha256": controls,
        "findings": findings,
    }, indent=2))


if __name__ == "__main__":
    main()
