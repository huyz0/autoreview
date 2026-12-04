"""Verify exact native replay of the pinned Elixir rules and mixed-scope controls."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
MAPPINGS = {
    "deprecated-bnot-operator": ("best-practice", "elixir-deprecated-bnot-operator"),
    "deprecated-bxor-operator": ("best-practice", "elixir-deprecated-bxor-operator"),
    "deprecated-calendar-iso-day-of-week-3": ("best-practice", "elixir-deprecated-calendar-iso-day-of-week-3"),
    "deprecated-use-bitwise": ("best-practice", "elixir-deprecated-use-bitwise"),
    "enum-map-into": ("best-practice", "elixir-enum-map-then-into-map"),
    "enum-map-join": ("best-practice", "elixir-enum-map-then-join"),
    "atom-exhaustion": ("correctness", "elixir-request-input-to-atom-creation"),
}
RULES = {native for _, native in MAPPINGS.values()}


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        capture_output=True, check=True,
    ).stdout


def commit(repo, label):
    git(repo, "add", "-A")
    git(repo, "commit", "--allow-empty", "-qm", label)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def pinned_files(repo, tree):
    evidence = []
    wanted = []
    for name, (family, native) in MAPPINGS.items():
        stem = f"elixir/lang/{family}/{name}"
        definition = git(tree, "show", f"{PIN}:{stem}.yaml")
        rule = name.replace("-", "_")
        assert re.search(rf"^\s*- id: {rule}\s*$", definition.decode(), re.MULTILINE)
        for suffix in (".exs", ".fixed.exs"):
            fixture = git(tree, "show", f"{PIN}:{stem}{suffix}")
            path = f"{name}{suffix}"
            (repo / path).write_bytes(fixture)
            markers = {"ruleid": [], "ok": []}
            for line, text in enumerate(fixture.decode().splitlines(), 1):
                match = re.fullmatch(rf"\s*#\s*(ruleid|ok):\s*{rule}\s*", text)
                if match:
                    markers[match[1]].append(line + 1)
            if suffix == ".exs" and name != "atom-exhaustion":
                wanted.extend((native, path, line) for line in markers["ruleid"])
            evidence.append({"path": path, "native_rule": native, "upstream_rule": rule,
                             "markers": markers, "definition_sha256": hashlib.sha256(definition).hexdigest(),
                             "fixture_sha256": hashlib.sha256(fixture).hexdigest()})
    return evidence, wanted


def replay(cli, tree, repo):
    git(repo, "init", "-q")
    base = commit(repo, "Empty Elixir fixture baseline")
    evidence, wanted = pinned_files(repo, tree)
    controls = (HERE / "controls.exs").read_bytes()
    path = "native-controls.exs"
    (repo / path).write_bytes(controls)
    wanted.extend([
        ("elixir-deprecated-bnot-operator", path, 13),
        ("elixir-deprecated-bnot-operator", path, 14),
        ("elixir-deprecated-bxor-operator", path, 14),
        ("elixir-request-input-to-atom-creation", path, 27),
    ])
    head = commit(repo, "Pinned Elixir fixtures and native controls")
    report = repo.parent / "report.json"
    done = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=repo, capture_output=True,
    )
    assert report.is_file(), done.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    coverage = data.get("analysisCoverage", [])
    assert done.returncode == 0 or (done.returncode == 1 and coverage), done.stderr.decode()
    assert not any(issue.get("rule") in RULES for issue in coverage), coverage
    findings = []
    for item in data["findings"]:
        native = item["source"].get("ruleId")
        if native in RULES:
            site = item["location"]
            findings.append((native, site["path"], site["range"]["startLine"]))
    findings.sort()
    assert findings == sorted(wanted), {"wanted": sorted(wanted), "actual": findings}
    return {"upstream_pin": PIN, "cli_sha256": hashlib.sha256(cli.read_bytes()).hexdigest(),
            "pinned_fixtures": evidence, "findings": findings,
            "controls_sha256": hashlib.sha256(controls).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="elixir-remaining-") as temp:
        repo = Path(temp) / "repo"
        repo.mkdir()
        evidence = replay(args.cli.resolve(), args.upstream.resolve(), repo)
    content = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(content)
    else:
        print(content, end="")


if __name__ == "__main__":
    main()
