"""Replay Rust executable origin rules using static source inspection."""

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
PINS = ("args", "args-os", "current-exe")
RULE = "rust-process-launch-uses-unverified-executable-origin"
CONTROL = "controls/main.rs"


def stage_fixtures(repo, upstream, env):
    receipts = {}
    for pin in PINS:
        stem = f"rust/lang/security/{pin}"
        definition = git(upstream, env, "show", f"{PIN}:{stem}.yml")
        fixture = git(upstream, env, "show", f"{PIN}:{stem}.rs")
        assert re.search(rb"^\s*(?:- )?id: " + pin.encode() + rb"\s*$", definition, re.M)
        labels = {"ruleid": [], "ok": []}
        for line, source in enumerate(fixture.decode().splitlines(), 1):
            match = re.fullmatch(rf"\s*//\s*(ruleid|ok):\s*{pin}\s*", source)
            if match:
                labels[match[1]].append(line + 1)
        assert labels["ruleid"], (pin, labels)
        put(repo, f"pins/{pin}.rs", fixture)
        receipts[pin] = {
            "definition_sha256": sha256(definition).hexdigest(),
            "source_sha256": sha256(fixture).hexdigest(),
            "annotation_targets": labels,
        }
    control = (HERE / "controls.rs").read_bytes()
    put(repo, CONTROL, control)
    markers = {}
    for line, source in enumerate(control.decode().splitlines(), 1):
        if match := re.search(r"// (source|finding): ([a-z-]+)$", source):
            kind, pin = match.groups()
            markers.setdefault(pin, {})[kind] = line
    assert set(markers) == set(PINS)
    expected = sorted((CONTROL, marker["finding"], marker["source"]) for marker in markers.values())
    return receipts, sha256(control).hexdigest(), expected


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
        [related] = finding["relatedLocations"]
        assert related["path"] == primary["path"], (primary, related)
        found.append((primary["path"], primary["range"]["startLine"], related["range"]["startLine"]))
    assert sorted(found) == expected, (found, expected)
    return [
        {"rule": RULE, "path": path, "launch_line": line, "source_line": origin}
        for path, line, origin in sorted(found)
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    env = safe_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-executable-origin-") as directory:
        stage = Path(directory)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Static executable origin fixtures\n")
        base = commit(repo, env, "Empty fixture baseline")
        pins, control_hash, expected = stage_fixtures(repo, args.upstream, env)
        head = commit(repo, env, "Stage pinned executable origin files and controls")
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
