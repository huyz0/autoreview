"""Replay project cooldown declarations against their version-bound native rules."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
PROJECTS = {
    "bun": (
        "bun-missing-minimum-release-age", "bunfig.toml", "package.json",
        '{"packageManager":"bun@1.3.0"}\n', '{"packageManager":"bun@1.2.9"}\n',
        "[install]", "minimumReleaseAge", "bun-explicit-minimum-release-age-zero",
        "bun-project-minimum-release-age-policy", "bunMinimumDays",
    ),
    "poetry": (
        "poetry-missing-solver-min-release-age", "poetry.toml", "pyproject.toml",
        '[tool.poetry]\nrequires-poetry = ">=2.4,<3.0"\n',
        '[tool.poetry]\nrequires-poetry = ">=2.3,<3.0"\n',
        "[solver]", "min-release-age", "poetry-explicit-minimum-release-age-zero",
        "poetry-project-minimum-release-age-policy", "poetryMinimumDays",
    ),
}
# Each document annotation and policy disposition is independently inspected.
# The malformed Bun document does not parse as TOML and is outside this rule.
EXPECTED = {
    "bun": ["missing", None, None, "policy", "zero", "policy", None, None, "policy"],
    "poetry": ["missing", "zero", "policy", None, None, None, None, "missing", "missing",
               "policy", None, "policy", "policy"],
}


def git(repo, *arguments):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Audit Fixture",
         "-c", "user.email=audit-fixture@example.invalid", "-c", "commit.gpgsign=false",
         *arguments],
        stderr=subprocess.PIPE,
        text=True,
    ).strip()


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", message)
    return git(repo, "rev-parse", "HEAD")


def pinned_cases(upstream, upstream_id, project):
    prefix = f"package_managers/{project}/{upstream_id}"
    definition = subprocess.check_output(
        ["git", "-C", upstream, "show", f"{PIN}:{prefix}.yaml"]
    )
    fixture = subprocess.check_output(
        ["git", "-C", upstream, "show", f"{PIN}:{prefix}.test.toml"]
    )
    cases = re.split(r"^---[ \t]*\n", fixture.decode(), flags=re.MULTILINE)[1:]
    assert len(cases) == len(EXPECTED[project]), (project, cases)
    return {
        "definition": f"{prefix}.yaml",
        "definition_sha256": sha256(definition).hexdigest(),
        "fixture": f"{prefix}.test.toml",
        "fixture_sha256": sha256(fixture).hexdigest(),
    }, cases


def controls(project):
    if project == "bun":
        return [
            ("inline config", "install = { production = true }\n", True, "missing", 1),
            ("typed boundary", "[install]\nminimumReleaseAge = 604800\n", True, None, 0),
            ("older package manager", "[install]\nminimumReleaseAge = 1\n", False, None, 0),
            ("unrelated section", "[run]\nshell = 'system'\n", True, None, 0),
        ]
    return [
        ("inline config", "solver = { lazy-wheel = true }\n", True, "missing", 1),
        ("typed boundary", "[solver]\nmin-release-age = 7\n", True, None, 0),
        ("older package manager", "[solver]\nmin-release-age = 1\n", False, None, 0),
        ("unrelated section", "[virtualenvs]\ncreate = true\n", True, None, 0),
    ]


def probe(cli, repo, config, case, source, days, key, prior, ids):
    declaration = repo / config
    declaration.write_text(source, encoding="utf-8")
    options = repo / ".autoreview/config.yaml"
    options.parent.mkdir(exist_ok=True)
    options.write_text(
        f"artifactChecks:\n  dependencyReleaseAge:\n    {key}: {days}\n" if days else "{}\n",
        encoding="utf-8",
    )
    head = commit(repo, case)
    report_path = repo.parent / "last-report.json"
    report_path.unlink(missing_ok=True)
    result = subprocess.run(
        [cli, "diff", "--base", prior, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report_path],
        cwd=repo, capture_output=True, text=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(ids),
                 XDG_CACHE_HOME=str(repo.parent / "cache")),
    )
    assert report_path.is_file(), result.stderr
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"] == {"base": prior, "head": head}
    hits = [
        (item["source"]["ruleId"], item["location"]["path"], item["location"]["range"]["startLine"])
        for item in report["findings"] if item["source"].get("ruleId") in ids
    ]
    assert result.returncode == 0 and not report.get("analysisCoverage"), (case, result.stderr)
    return head, hits


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("detector_commit")
    parser.add_argument("--baseline", action="store_true")
    args = parser.parse_args()
    assert git(args.upstream, "rev-parse", "HEAD") == PIN
    evidence = {"semgrep_pin": PIN, "detector_commit": args.detector_commit,
                "baseline": args.baseline, "projects": {}}
    with args.cli.open("rb") as binary:
        evidence["cli_sha256"] = file_digest(binary, "sha256").hexdigest()
    with tempfile.TemporaryDirectory(prefix="package-age-replay-") as directory:
        for project, fields in PROJECTS.items():
            (upstream_id, config, manifest, current, older, section, setting,
             zero_id, policy_id, scope_key) = fields
            provenance, sources = pinned_cases(args.upstream, upstream_id, project)
            repo = Path(directory) / project
            repo.mkdir()
            git(repo, "init", "-q")
            (repo / manifest).write_text(current, encoding="utf-8")
            base = commit(repo, "Initial worktree")
            cases = []
            for index, (source, signal) in enumerate(zip(sources, EXPECTED[project], strict=True)):
                reference = section if signal == "missing" else setting
                line = next((i for i, row in enumerate(source.splitlines(), 1)
                             if row.startswith(reference)), None)
                markers = [row.strip() for row in source.splitlines()
                           if row.strip().startswith(("# ruleid:", "# ok:"))]
                assert len(markers) == 1 and markers[0].endswith(upstream_id), (project, source)
                cases.append((f"pinned document {index + 1}", source, True, signal, line, markers[0]))
            cases.extend((*case, None) for case in controls(project))
            runs = []
            for case, source, supported, signal, line, marker in cases:
                (repo / manifest).write_text(current if supported else older, encoding="utf-8")
                for days in (None, 7):
                    want_id = zero_id if signal == "zero" else (
                        policy_id if days and signal and not args.baseline else None
                    )
                    head, actual = probe(args.cli, repo, config, case, source, days,
                                         scope_key, base, (zero_id, policy_id))
                    expected = [(want_id, config, line)] if want_id else []
                    assert actual == expected, (project, case, days, expected, actual)
                    runs.append({"case": case, "upstream_marker": marker, "fixture_commit": head,
                                 "minimum_days": days, "exact_native_hits": actual})
            evidence["projects"][project] = {"pinned": provenance, "runs": runs}
    print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    main()
