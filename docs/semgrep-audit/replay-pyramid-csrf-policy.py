"""Replay four pinned Pyramid CSRF definitions with exact native rule selection."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "python-pyramid-csrf-policy"
CHECKS = ("viewRequireCsrf", "defaultRequireCsrf", "defaultCheckOrigin")
FIXTURES = (
    ("audit", "csrf-check-disabled", "viewRequireCsrf", 22),
    ("security", "csrf-check-disabled-globally", "defaultRequireCsrf", 13),
    ("audit", "csrf-origin-check-disabled-globally", "defaultCheckOrigin", 13),
    ("audit", "csrf-origin-check-disabled", None, 22),
)
CONTROL_PATH = "production/controls/csrf.py"
CONTROL = """from pyramid.config import Configurator as PyramidConfig
from pyramid.response import Response
from pyramid.view import view_config as pyramid_view
from unrelated import Configurator as OtherConfig
from unrelated import view_config as other_view

DISABLED = False

@pyramid_view(route_name="change_email", request_method="POST",
              require_csrf=DISABLED)  # expect viewRequireCsrf
def change_email(request):
    return Response("updated")

@pyramid_view(route_name="settings", request_method="POST", require_csrf=True)
def change_settings(request):
    return Response("updated")

@pyramid_view(route_name="billing", request_method="POST")
def billing(request):
    return Response("updated")

@other_view(route_name="other", require_csrf=False)
def other(request):
    return Response("updated")

def routes(settings, runtime_flag, dynamic_options):
    config = PyramidConfig(settings=settings)
    alias = config
    alias.add_view(change_email, route_name="change_email",
                   request_method="POST", require_csrf=False)  # expect viewRequireCsrf
    alias.add_view(change_settings, route_name="settings", require_csrf=True)
    alias.add_view(billing, route_name="billing", require_csrf=runtime_flag)
    alias.set_default_csrf_options(require_csrf=True, check_origin=True)
    alias.set_default_csrf_options(**dynamic_options)
    alias.set_default_csrf_options(require_csrf=runtime_flag, check_origin=runtime_flag)
    alias.set_default_csrf_options(
        require_csrf=False,  # expect defaultRequireCsrf
        check_origin=False,  # expect defaultCheckOrigin
    )

def include_csrf(config: PyramidConfig):
    config.set_default_csrf_options(require_csrf=False)  # expect defaultRequireCsrf

def non_pyramid():
    config = OtherConfig()
    config.add_view(change_email, require_csrf=False)
    config.set_default_csrf_options(require_csrf=False, check_origin=False)

def shadowed_globals():
    config = PyramidConfig()
    config = OtherConfig()
    config.set_default_csrf_options(require_csrf=False, check_origin=False)
"""
OUTSIDE_PATH = "development/local.py"
OUTSIDE = """from pyramid.config import Configurator

def local_test_config():
    config = Configurator()
    config.set_default_csrf_options(require_csrf=False, check_origin=False)
"""


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def write(repo, path, data):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def marked_lines(data, annotation, rule):
    return [
        line + 1 for line, content in enumerate(data.decode().splitlines(), 1)
        if f"{annotation}: {rule}" in content
    ]


def write_fixtures(repo, upstream):
    evidence = []
    expected = {check: {} for check in CHECKS}
    for family, name, check, clean_line in FIXTURES:
        upstream_id = f"pyramid-{name}"
        source_dir = f"python/pyramid/{family}"
        definition = f"{source_dir}/{name}.yaml"
        rule = git(upstream, "show", f"{PIN}:{definition}")
        assert f"id: {upstream_id}".encode() in rule, definition
        snapshots = []
        for fixed in (False, True):
            filename = f"{name}{'.fixed' if fixed else ''}.py"
            source = f"{source_dir}/{filename}"
            data = git(upstream, "show", f"{PIN}:{source}")
            positives = marked_lines(data, "ruleid", upstream_id)
            clean = marked_lines(data, "ok", upstream_id)
            assert positives == [7] and clean == [clean_line], (source, positives, clean)
            assert ("=True" if fixed else "=False") in data.decode().splitlines()[6], source
            path = f"production/pinned/{filename}"
            write(repo, path, data)
            native_lines = [] if fixed or check is None else positives
            if native_lines:
                expected[check][path] = native_lines
            snapshots.append({
                "path_at_pin": source,
                "replay_path": path,
                "sha256": hashlib.sha256(data).hexdigest(),
                "fixed_copy": fixed,
                "upstream_marked_lines": positives,
                "upstream_clean_lines": clean,
                "expected_native_lines": native_lines,
            })
        evidence.append({
            "path_at_pin": definition,
            "upstream_rule_id": upstream_id,
            "definition_sha256": hashlib.sha256(rule).hexdigest(),
            "check": check,
            "native_rule_id": RULE if check else None,
            "fixtures": snapshots,
        })

    write(repo, CONTROL_PATH, CONTROL.encode())
    for line, content in enumerate(CONTROL.splitlines(), 1):
        _, marker, check = content.partition("# expect ")
        if marker:
            expected[check].setdefault(CONTROL_PATH, []).append(line)
    write(repo, OUTSIDE_PATH, OUTSIDE.encode())
    return evidence, expected


def replay(cli, repo, output, base, label, policies):
    config = {"artifactChecks": {"pyramidCsrf": policies}} if policies else {}
    write(repo, ".autoreview/config.yaml", json.dumps(config).encode())
    head = commit(repo, label)
    report_path = output / "report.json"
    report_path.unlink(missing_ok=True)
    result = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--aspects", "security", "--static-only", "--report-json", report_path],
        cwd=repo,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=RULE, XDG_CACHE_HOME=str(output / "cache")),
        capture_output=True,
    )
    assert report_path.is_file(), result.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"]["head"] == head
    assert result.returncode == 0 and not report.get("analysisCoverage"), (
        result.returncode, report.get("analysisCoverage"), result.stderr.decode(),
    )
    exact_hits = {}
    for finding in report["findings"]:
        if finding["source"].get("ruleId") == RULE:
            location = finding["location"]
            path, line = location["path"], location["range"]["startLine"]
            exact_hits.setdefault(path, []).append(line)
    return {
        "case": label,
        "fixture_commit": head,
        "scopes": policies,
        "exact_native_hits": {path: sorted(lines) for path, lines in exact_hits.items()},
    }


def cases(expected):
    yield "policy off", [], {}
    combined = {}
    paths = ["production/**/*.py"]
    for check in CHECKS:
        yield f"{check} only", [{"paths": paths, "checks": [check]}], expected[check]
        for path, lines in expected[check].items():
            combined.setdefault(path, []).extend(lines)
    yield "all checks", [{"paths": paths, "checks": list(CHECKS)}], {
        path: sorted(lines) for path, lines in combined.items()
    }
    yield "nonmatching scope", [{"paths": ["other/**/*.py"], "checks": list(CHECKS)}], {}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("detector_commit")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-pyramid-csrf-policy-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        evidence, expected = write_fixtures(repo, args.upstream)
        results = []
        for label, policies, wanted in cases(expected):
            case = replay(args.cli, repo, output, base, label, policies)
            assert case["exact_native_hits"] == wanted, (case, wanted)
            results.append(case)
    with args.cli.open("rb") as executable:
        cli_sha256 = hashlib.file_digest(executable, "sha256").hexdigest()
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": args.detector_commit,
        "cli_sha256": cli_sha256,
        "native_rule_id": RULE,
        "upstream_mappings": evidence,
        "controls": [CONTROL_PATH, OUTSIDE_PATH],
        "official_sources": [
            "https://github.com/Pylons/pyramid/blob/1.7.6/pyramid/config/views.py#L190",
            "https://github.com/Pylons/pyramid/blob/1.10.8/src/pyramid/config/views.py#L259",
            "https://github.com/Pylons/pyramid/blob/2.0.2/src/pyramid/view.py#L240-L246",
            "https://github.com/Pylons/pyramid/blob/2.0.2/src/pyramid/config/views.py#L241-L268",
            "https://github.com/Pylons/pyramid/blob/2.0.2/src/pyramid/config/views.py#L1159-L1163",
            "https://github.com/Pylons/pyramid/blob/2.0.2/src/pyramid/config/security.py#L258-L316",
        ],
        "semantic_notes": [
            ("Pyramid forwards view_config settings to add_view. Its built-in require_csrf option "
            "can override the global default. Pyramid has no built-in check_origin view option. "
            "A custom view predicate or deriver with that name has application-specific semantics."),
            ("set_default_csrf_options(check_origin=False) disables the automated Origin and "
            "Referer checks. It does not disable CSRF token checks."),
            ("The scoped policy checks explicit static False only. It does not infer changed "
            "state, browser credential use, runtime framework settings or a missing CSRF setup. "
            "The view option and default origin check use keywords because the positional layouts "
            "differ across Pyramid releases."),
        ],
        "cases": results,
    }, indent=2))


if __name__ == "__main__":
    main()
