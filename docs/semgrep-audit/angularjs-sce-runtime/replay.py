"""Replay pinned AngularJS trust rules and independent, bound input controls."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "angularjs-sce-trust-untrusted-input"
CONFIG = {"angularjs-sce-disabled", "angularjs-resource-url-unbounded-trust"}
PINNED = {
    "detect-angular-trust-as-css": "detect-angular-trust-as-css-method",
    "detect-angular-trust-as-html-method": "detect-angular-trust-as-html-method",
    "detect-angular-trust-as-js-method": "detect-angular-trust-as-js-method",
    "detect-angular-trust-as-method": "detect-angular-trust-as-method",
    "detect-angular-trust-as-resourceurl-method": "detect-angular-trust-as-resourceurl-method",
    "detect-angular-trust-as-url-method": "detect-angular-trust-as-url-method",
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


def digest(content):
    return hashlib.sha256(content).hexdigest()


def replay(cli, tree, repo):
    git(repo, "init", "-q")
    base = commit(repo, "Empty AngularJS fixture baseline")
    fixtures = []
    for file, upstream_rule in PINNED.items():
        stem = f"javascript/angular/security/{file}"
        definition = git(tree, "show", f"{PIN}:{stem}.yaml")
        source = git(tree, "show", f"{PIN}:{stem}.js")
        assert re.search(rf"^\s*- id: {re.escape(upstream_rule)}\s*$", definition.decode(), re.MULTILINE)
        path = f"{file}.js"
        (repo / path).write_bytes(source)
        markers = {"ruleid": [], "ok": []}
        for line, value in enumerate(source.decode().splitlines(), 1):
            match = re.fullmatch(rf"\s*//\s*(ruleid|ok):\s*{re.escape(upstream_rule)}\s*", value)
            if match:
                markers[match[1]].append(line + 1)
        fixtures.append({"path": path, "upstream_rule": upstream_rule, "markers": markers,
                         "definition_sha256": digest(definition), "fixture_sha256": digest(source)})
    control = (HERE / "controls.js").read_bytes()
    (repo / "controls.js").write_bytes(control)
    (repo / "provider-controls.js").write_text(
        """const app = angular.module("providers", []);
app.config(["$sceProvider", "$sceDelegateProvider", function (sce, delegate) {
  sce.enabled(false);
  delegate.trustedResourceUrlList(["**"]);
}]);
"""
    )
    head = commit(repo, "Pinned AngularJS sources and bound URL controls")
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
    assert not any(issue.get("rule") in CONFIG | {RULE} for issue in coverage), coverage
    findings = []
    related = []
    for item in data["findings"]:
        rule = item["source"].get("ruleId")
        if rule in CONFIG | {RULE}:
            site = item["location"]
            findings.append((rule, site["path"], site["range"]["startLine"]))
            if rule == RULE:
                reads = [(loc["path"], loc["range"]["startLine"]) for loc in item["relatedLocations"]]
                assert len(reads) == 1 and reads[0][0] == "controls.js", item
                related.append((site["range"]["startLine"], reads[0][1]))
    wanted = [(RULE, "controls.js", line) for line, value in enumerate(control.decode().splitlines(), 1)
              if value.endswith("// finding: runtime trust")]
    wanted.extend([
        ("angularjs-sce-disabled", "provider-controls.js", 3),
        ("angularjs-resource-url-unbounded-trust", "provider-controls.js", 4),
    ])
    assert sorted(findings) == sorted(wanted), {"wanted": sorted(wanted), "actual": sorted(findings)}
    return {
        "upstream_pin": PIN, "cli_sha256": digest(cli.read_bytes()), "fixtures": fixtures,
        "controls_sha256": digest(control), "findings": sorted(findings), "related_input_reads": sorted(related),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="angularjs-sce-runtime-") as temp:
        repo = Path(temp) / "repo"
        repo.mkdir()
        evidence = replay(args.cli.resolve(), args.upstream.resolve(), repo)
    result = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(result)
    else:
        print(result, end="")


if __name__ == "__main__":
    main()
