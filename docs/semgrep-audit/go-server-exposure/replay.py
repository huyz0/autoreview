"""Replay Go HTTP directory listing and Gorilla WebSocket origin checks."""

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
DIRECTORY = "go-http-stock-file-server-directory-listing"
WEBSOCKET = "go-gorilla-websocket-unconditional-origin"
PINS = {
    "fs-directory-listing": "go/lang/security/audit/net/fs-directory-listing",
    "websocket-missing-origin-check": "go/gorilla/security/audit/websocket-missing-origin-check",
}
CONTROL = "controls/routes.go"
RULES = {"directory": DIRECTORY, "websocket": WEBSOCKET}


def stage_fixtures(repo, upstream, env):
    receipts = {}
    for pin, stem in PINS.items():
        definition = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
        fixture = git(upstream, env, "show", f"{PIN}:{stem}.go")
        assert re.search(rb"^\s*(?:- )?id: " + pin.encode() + rb"\s*$", definition, re.M)
        labels = {"ruleid": [], "ok": []}
        for line, source in enumerate(fixture.decode().splitlines(), 1):
            match = re.fullmatch(rf"\s*//\s*(ruleid|ok):\s*{pin}\s*", source)
            if match:
                labels[match[1]].append(line + 1)
        assert all(labels.values()), (pin, labels)
        put(repo, f"pins/{pin}/main.go", fixture)
        receipts[pin] = {
            "definition_sha256": sha256(definition).hexdigest(),
            "source_sha256": sha256(fixture).hexdigest(),
            "annotation_targets": labels,
        }

    control = (HERE / "controls.go").read_bytes()
    put(repo, CONTROL, control)
    markers = {}
    for line, source in enumerate(control.decode().splitlines(), 1):
        if match := re.search(r"// (source|finding): ([a-z-]+)$", source):
            kind, key = match.groups()
            markers.setdefault(key, {})[kind] = line
    assert set(markers) == set(RULES)
    expected = [
        (RULES[key], CONTROL, marker["finding"], marker["source"])
        for key, marker in markers.items()
    ]
    expected.extend(
        (DIRECTORY, "pins/fs-directory-listing/main.go", launch, origin)
        for launch, origin in zip(
            receipts["fs-directory-listing"]["annotation_targets"]["ruleid"],
            (9, 15, 23, 30), strict=True
        )
    )
    return receipts, sha256(control).hexdigest(), sorted(expected)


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
    coverage = data.get("analysisCoverage", [])
    assert proc.returncode == (1 if coverage else 0), proc.stderr.decode()
    for issue in coverage:
        typed_call_sequence = (
            issue.get("analyzer") == "call-sequence"
            and issue.get("reason") == "typed_go_error_source_unavailable"
            and issue.get("rule") == "go-project-error-result-unobserved"
        )
        fixture_dependency = (
            issue.get("analyzer") == "golangci-lint"
            and issue.get("reason") == "tool_failed"
            and "github.com/gorilla/websocket" in issue["detail"]
            and "go.mod file not found" in issue["detail"]
        )
        assert typed_call_sequence or fixture_dependency, issue
    assert data["target"]["commits"] == {"base": base, "head": head}
    found = []
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule not in RULES.values():
            continue
        primary = finding["location"]
        [related] = finding["relatedLocations"]
        assert related["path"] == primary["path"], (primary, related)
        found.append((rule, primary["path"], primary["range"]["startLine"], related["range"]["startLine"]))
    assert sorted(found) == expected, (found, expected)
    return coverage, [
        {"rule": rule, "path": path, "activation_line": line, "configuration_line": config}
        for rule, path, line, config in sorted(found)
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    env = safe_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-go-server-exposure-") as directory:
        stage = Path(directory)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Go HTTP source review fixtures\n")
        base = commit(repo, env, "Empty fixture baseline")
        pins, control_hash, expected = stage_fixtures(repo, args.upstream, env)
        head = commit(repo, env, "Stage pinned HTTP source and independent controls")
        coverage, findings = replay(args.cli, repo, stage / "report.json", env, base, head, expected)
    print(json.dumps({
        "semgrep_pin": PIN,
        "cli_sha256": digest,
        "base": base,
        "head": head,
        "pins": pins,
        "controls_sha256": {CONTROL: control_hash},
        "analysis_coverage": coverage,
        "findings": findings,
    }, indent=2))


if __name__ == "__main__":
    main()
