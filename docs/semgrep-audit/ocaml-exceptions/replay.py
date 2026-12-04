"""Verify native scope for the pinned OCaml exception-handling rules."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RAISE = "ocaml-aliased-exception-raise-loses-backtrace"
FIND = "ocaml-find-without-not-found-handler"
MUTEX = "ocaml-mutex-unlock-can-be-skipped"
MAPPINGS = {
    "exception": ("bad-reraise", RAISE),
    "hashtbl": ("hashtbl-find-outside-try", FIND),
    "list": ("list-find-outside-try", FIND),
    "mutex": ("mutex-lock-exn", MUTEX),
}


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


def replay(cli, tree, repo):
    git(repo, "init", "-q")
    base = commit(repo, "Empty OCaml fixture baseline")
    fixtures = []
    for name, (rule, native) in MAPPINGS.items():
        stem = f"ocaml/lang/best-practice/{name}"
        definition = git(tree, "show", f"{PIN}:{stem}.yaml")
        source = git(tree, "show", f"{PIN}:{stem}.ml")
        assert re.search(rf"^\s*- id: {rule}\s*$", definition.decode(), re.MULTILINE)
        path = f"fixture_{name}.ml"
        (repo / path).write_bytes(source)
        markers = {"ruleid": [], "ok": []}
        for line, value in enumerate(source.decode().splitlines(), 1):
            match = re.fullmatch(rf"\s*\(\*\s*(ruleid|ok):\s*{rule}\s*\*\)", value)
            if match:
                markers[match[1]].append(line + 1)
        fixtures.append({"path": path, "native_rule": native, "upstream_rule": rule,
                         "markers": markers, "definition_sha256": hashlib.sha256(definition).hexdigest(),
                         "fixture_sha256": hashlib.sha256(source).hexdigest()})
    controls = (HERE / "controls.ml").read_bytes()
    (repo / "native_controls.ml").write_bytes(controls)
    (repo / "shadowed_raise.ml").write_text(
        "let raise value = value\n"
        "let demo work =\n"
        "  try work () with caught -> let saved = caught in raise saved\n"
    )
    wanted = [
        (FIND, "fixture_hashtbl.ml", 3), (FIND, "fixture_hashtbl.ml", 23),
        (FIND, "fixture_hashtbl.ml", 30),
        (RAISE, "native_controls.ml", 4), (RAISE, "native_controls.ml", 10),
        (FIND, "native_controls.ml", 28), (FIND, "native_controls.ml", 36),
        (FIND, "native_controls.ml", 43), (MUTEX, "native_controls.ml", 35),
    ]
    head = commit(repo, "Pinned and independent OCaml exception cases")
    report = repo.parent / "report.json"
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=repo, capture_output=True,
    )
    assert report.is_file(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == 0 or (run.returncode == 1 and coverage), run.stderr.decode()
    assert not any(issue.get("rule") in {FIND, RAISE, MUTEX} for issue in coverage), coverage
    findings = []
    for item in data["findings"]:
        native = item["source"].get("ruleId")
        if native in {FIND, RAISE, MUTEX}:
            site = item["location"]
            findings.append((native, site["path"], site["range"]["startLine"]))
    findings.sort()
    assert findings == sorted(wanted), {"wanted": sorted(wanted), "actual": findings}
    return {"upstream_pin": PIN, "cli_sha256": hashlib.sha256(cli.read_bytes()).hexdigest(),
            "controls_sha256": hashlib.sha256(controls).hexdigest(),
            "pinned_fixtures": fixtures, "findings": findings}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ocaml-exceptions-") as temp:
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
