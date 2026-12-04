"""Replay pinned C formatting and memory-clear definitions and controls."""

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
PINS = (
    "info-leak-on-non-formated-string",
    "insecure-use-printf-fn",
    "insecure-use-memset",
)
RULES = {
    "format": "c-argv-used-as-printf-format",
    "wipe": "c-derived-key-cleared-with-memset",
}
CONTROL = "controls/examples.c"


def fixtures(repo, upstream, env):
    pins = {}
    for pin in PINS:
        file_name = "info-leak-on-non-formatted-string" if pin == PINS[0] else pin
        stem = f"c/lang/security/{file_name}"
        definition = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
        fixture = git(upstream, env, "show", f"{PIN}:{stem}.c")
        assert re.search(rb"^\s*(?:- )?id: " + pin.encode() + rb"\s*$", definition, re.M)
        markers = {"ruleid": [], "ok": []}
        for line, source in enumerate(fixture.decode().splitlines(), 1):
            if match := re.fullmatch(rf"\s*//\s*(ruleid|ok):\s*{pin}\s*", source):
                markers[match[1]].append(line + 1)
        assert markers["ruleid"], (pin, markers)
        put(repo, f"pins/{pin}.c", fixture)
        pins[pin] = {
            "definition_sha256": sha256(definition).hexdigest(),
            "source_sha256": sha256(fixture).hexdigest(),
            "annotation_targets": markers,
        }
    control = (HERE / "controls.c").read_bytes()
    put(repo, CONTROL, control)
    sources, findings = {}, []
    for line, source in enumerate(control.decode().splitlines(), 1):
        if match := re.search(r"// (source|finding): (format|wipe)$", source):
            kind, key = match.groups()
            if kind == "source":
                assert key not in sources, key
                sources[key] = line
            else:
                findings.append((RULES[key], CONTROL, line, sources[key]))
    assert set(sources) == set(RULES) and len(findings) == 3
    return pins, sha256(control).hexdigest(), sorted(findings)


def replay(cli, repo, report, env, base, head, expected):
    env = dict(
        env,
        AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(RULES.values())),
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
    observed = []
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule not in RULES.values():
            continue
        primary = finding["location"]
        path, line = primary["path"], primary["range"]["startLine"]
        related = finding["relatedLocations"]
        assert len(related) == (2 if rule == RULES["format"] else 1), related
        assert all(item["path"] == path for item in related), related
        observed.append((rule, path, line, related[-1]["range"]["startLine"]))
    assert sorted(observed) == expected, (observed, expected)
    return [
        {"rule": rule, "path": path, "activation_line": line, "source_line": origin}
        for rule, path, line, origin in sorted(observed)
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    env = safe_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-c-libc-provenance-") as directory:
        stage = Path(directory)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Static C source fixtures\n")
        base = commit(repo, env, "Empty fixture baseline")
        pins, control_sha, expected = fixtures(repo, args.upstream, env)
        head = commit(repo, env, "Stage pinned C source and independent controls")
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
