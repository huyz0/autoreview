"""Replay the pinned Go response writer examples plus independent native controls."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
NATIVE = "go-request-data-in-raw-html-response"
UPSTREAM = {
    "no-direct-write-to-responsewriter": "audit/xss",
    "no-fprintf-to-responsewriter": "audit/xss",
    "no-io-writestring-to-responsewriter": "audit/xss",
    "no-printf-in-responsewriter": "audit/xss",
    "raw-html-format": "injection",
}
HERE = Path(__file__).resolve().parent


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


def replay(cli, upstream, repo):
    git(repo, "init", "-q")
    base = commit(repo, "Empty fixture baseline")
    pinned = []
    for rule, directory in UPSTREAM.items():
        stem = f"go/lang/security/{directory}/{rule}"
        yaml, go = (git(upstream, "show", f"{PIN}:{stem}.{suffix}") for suffix in ("yaml", "go"))
        assert re.search(rf"^\s*- id: {re.escape(rule)}\s*$", yaml.decode(), re.MULTILINE)
        path = f"{rule}.go"
        (repo / path).write_bytes(go)
        markers = {"ruleid": [], "ok": []}
        for line, text in enumerate(go.decode().splitlines(), 1):
            match = re.fullmatch(rf"\s*//\s*(ruleid|ok):\s*{re.escape(rule)}\s*", text)
            if match:
                markers[match[1]].append(line + 1)
        pinned.append({"path": path, "upstream_rule": rule, "markers": markers,
                       "definition_sha256": hashlib.sha256(yaml).hexdigest(),
                       "fixture_sha256": hashlib.sha256(go).hexdigest()})
    controls = (HERE / "controls.go").read_bytes()
    path = "native-controls.go"
    (repo / path).write_bytes(controls)
    wanted = [(path, line) for line, text in enumerate(controls.decode().splitlines(), 1)
              if text.endswith("// finding: raw response")]
    head = commit(repo, "Pinned examples and native controls")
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
    assert not any(issue.get("rule") == NATIVE for issue in coverage), coverage
    hits = []
    for finding in data["findings"]:
        if finding["source"].get("ruleId") != NATIVE:
            continue
        site = finding["location"]
        related = sorted(loc["range"]["startLine"] for loc in finding["relatedLocations"])
        assert len(related) == 2, finding
        hits.append((site["path"], site["range"]["startLine"], related))
    hits.sort()
    assert [(path, line) for path, line, _ in hits] == wanted, hits
    assert [sites for _, _, sites in hits] == [[12, 13], [18, 19], [24, 25], [29, 30]], hits
    return {"upstream_pin": PIN, "native_rule": NATIVE, "pinned_fixtures": pinned, "findings": hits,
            "controls_sha256": hashlib.sha256(controls).hexdigest(),
            "cli_sha256": hashlib.sha256(cli.read_bytes()).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="go-html-response-") as temp:
        repo = Path(temp) / "repo"
        repo.mkdir()
        result = replay(args.cli.resolve(), args.upstream.resolve(), repo)
    text = json.dumps(result, sort_keys=True, indent=2) + "\n"
    if args.output is None:
        print(text, end="")
    else:
        args.output.write_text(text)


if __name__ == "__main__":
    main()
