"""Replay pinned and supplemental Django URLConf definitions on one exact CLI."""

import argparse
import ast
from collections import Counter
from hashlib import sha256, file_digest
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import CONTROLS, VIEWS


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DETECTOR = "bde00596c9f62cf586b4adb3b0cfe13f5bea23df"
CLI_SHA = "6f5e81def4a005e131eea24b1d9273b5b60fcdcd9b92ff7a4f01afdcfd5032e0"
STEM = "python/django/maintainability/duplicate-path-assignment"
IDS = {
    "duplicate-path-assignment": "python-django-duplicate-url-path",
    "conflicting-path-assignment": "python-django-conflicting-url-path",
    "duplicate-path-assignment-different-names": "python-django-url-path-with-different-names",
    "duplicate-name-assignment": "python-django-duplicate-url-name",
}
MARKER = re.compile(r"^# (ruleid|ok|deepok): (.+)$")
UNBOUND_HEADER = "from django.urls import path\n\n"
BOUND_HEADER = "from django.urls import path\nfrom . import view, views\n\n"


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        check=True, capture_output=True, timeout=15,
    ).stdout


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def put(repo, relative, value):
    path = repo / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(value.encode() if isinstance(value, str) else value)


def pinned(repo, upstream):
    yaml = git(upstream, "show", f"{PIN}:{STEM}.yaml")
    raw = git(upstream, "show", f"{PIN}:{STEM}.py")
    definition = yaml.decode()
    assert set(re.findall(r"^  - id: (.+)$", definition, re.MULTILINE)) == set(IDS)
    put(repo, "pinned/raw/urls.py", raw)
    lines = raw.decode().splitlines()
    groups = {}
    for assignment in ast.parse(raw).body:
        if not isinstance(assignment, ast.Assign):
            continue
        assert len(assignment.targets) == 1 and assignment.targets[0].id == "urlpatterns"
        assert isinstance(assignment.value, ast.List)
        start, stop = assignment.lineno, assignment.end_lineno
        body = "\n".join(lines[start - 1:stop]) + "\n"
        markers = {}
        prior = start - 2
        while prior >= 0 and (match := MARKER.fullmatch(lines[prior])):
            markers[match[1]] = match[2].split(", ")
            prior -= 1
        assert markers
        name = f"list_{start:03}"
        normalized = {}
        for mode, header in (("unbound", UNBOUND_HEADER), ("bound", BOUND_HEADER)):
            module = f"pinned/{mode}/{name}"
            path = f"{module}/urls.py"
            source = header + body
            ast.parse(source, filename=path)
            put(repo, path, source)
            normalized[mode] = {"path": path, "body_start": header.count("\n") + 1}
            if mode == "bound":
                put(repo, f"{module}/views.py", VIEWS)
                put(repo, f"{module}/view.py", VIEWS)
        groups[name] = {
            "upstream_list_line": start,
            "upstream_route_lines": [route.lineno for route in assignment.value.elts],
            "markers": markers,
            "normalizations": normalized,
        }
    return {
        "definition_path": f"{STEM}.yaml",
        "fixture_path": f"{STEM}.py",
        "definition_sha256": sha256(yaml).hexdigest(),
        "fixture_sha256": sha256(raw).hexdigest(),
        "ids": IDS,
        "isolated_groups": groups,
    }


def stage_controls(repo):
    controls = {}
    for path, source in CONTROLS.items():
        path = f"controls/{path}"
        ast.parse(source, filename=path)
        put(repo, path, source)
        notes = {
            str(number): line.partition("  # ")[2] for number, line in enumerate(source.splitlines(), 1)
            if "  # " in line
        }
        controls[path] = {"sha256": sha256(source.encode()).hexdigest(), "notes": notes}
    return controls


def run(cli, repo, report, base, head):
    process = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=repo, capture_output=True, timeout=100,
        env=dict(
            os.environ,
            XDG_CACHE_HOME=str(report.parent / "cache"),
            AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(IDS.values())),
        ),
    )
    assert report.is_file(), process.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}
    coverage = data.get("analysisCoverage", [])
    assert process.returncode == 0 or (process.returncode == 1 and coverage), process.stderr.decode()
    exact, other = [], Counter()
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId", "")
        if rule not in IDS.values():
            other[rule] += 1
            continue
        where = finding["location"]
        earlier = finding.get("relatedLocations", [])
        assert len(earlier) == 1 and earlier[0]["path"] == where["path"], finding
        exact.append([where["path"], where["range"]["startLine"], rule,
                      earlier[0]["range"]["startLine"]])
    return {
        "fixture_head": head,
        "exact_findings": sorted(exact),
        "other_rule_counts": dict(sorted(other.items())),
        "analysis_coverage": coverage,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--compare-baseline", type=Path)
    parser.add_argument("--detector-commit")
    parser.add_argument("--expect-template-view", action="store_true")
    parser.add_argument("--expect-reexport", action="store_true")
    args = parser.parse_args()
    candidate = args.expect_template_view or args.expect_reexport
    if candidate and not (args.compare_baseline and args.detector_commit):
        parser.error("Candidate replay requires --compare-baseline and --detector-commit")
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    if not candidate:
        assert digest == CLI_SHA, digest
    with tempfile.TemporaryDirectory(prefix="autoreview-django-url-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        put(repo, "requirements.txt", "Django==5.2\n")
        base = commit(repo, "Django version fixture")
        upstream = pinned(repo, args.upstream)
        controls = stage_controls(repo)
        head = commit(repo, "Django URLConf pins and bound controls")
        result = run(args.cli, repo, output / "report.json", base, head)
    receipt = {"detector_commit": args.detector_commit or DETECTOR, "cli_sha256": digest, "semgrep_pin": PIN,
               "upstream": upstream, "controls": controls, "result": result}
    if args.compare_baseline:
        prior = json.loads(args.compare_baseline.read_bytes())
        wanted = list(prior["result"]["exact_findings"])
        if args.expect_template_view:
            path = "controls/class_view/urls.py"
            wanted.extend([
                [path, 5, IDS["duplicate-path-assignment"], 4],
                [path, 7, IDS["conflicting-path-assignment"], 6],
                [path, 9, IDS["duplicate-path-assignment-different-names"], 8],
                [path, 11, IDS["duplicate-name-assignment"], 10],
            ])
        if args.expect_reexport:
            path = "controls/reexport/urls.py"
            wanted.remove([path, 6, IDS["conflicting-path-assignment"], 5])
            wanted.append([path, 6, IDS["duplicate-path-assignment"], 5])
        assert sorted(wanted) == result["exact_findings"], {
            "wanted": sorted(wanted), "observed": result["exact_findings"]
        }
        for key in ("other_rule_counts", "analysis_coverage"):
            assert prior["result"][key] == result[key], (key, result[key])
        for key in ("semgrep_pin", "upstream", "controls"):
            assert prior[key] == receipt[key], key
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
