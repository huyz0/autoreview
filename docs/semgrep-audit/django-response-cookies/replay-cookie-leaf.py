"""Exact static replay for the Django response cookie dependency and repository policy."""

import argparse
import ast
from hashlib import file_digest
import json
import os
from pathlib import Path
from textwrap import dedent
import tempfile

import fixtures
import replay

RULE = "python-django-response-cookie-security-policy"
FLAGS = ("secure", "httpOnly", "sameSite")
REPORT_FLAGS = {"secure": "secure", "httponly": "httpOnly", "samesite": "sameSite"}
EXISTING_POSITIVES = {
    "cookie_django_missing_flags": FLAGS,
    "cookie_django_json_response": FLAGS,
    "cookie_django_explicit_http_preference": FLAGS,
    "cookie_django_cross_site_string_none": ("sameSite",),
}
NAME = "display_theme"
EXTRA = {
    "controls/cookie_positional.py": """
        def display():
            r = HttpResponse("ready")
            r.set_cookie("display_theme", "light", None, None, "/", None, False, False, "None")  # secure httpOnly sameSite
            return r
    """,
    "controls/cookie_mixed_dynamic.py": """
        def display(runtime_secure, runtime_samesite):
            r = HttpResponse("ready")
            r.set_cookie(key="display_theme", value="light", secure=runtime_secure, httponly=False, samesite=runtime_samesite)  # httpOnly
            return r
    """,
    "controls/cookie_multiline.py": """
        def display():
            r = HttpResponse("ready")
            r.set_cookie(  # sameSite
                "display_theme",
                "light",
                secure=False,  # secure
                httponly=False,  # httpOnly
            )
            return r
    """,
    "controls/cookie_other_name.py": """
        def display():
            r = HttpResponse("ready")
            r.set_cookie("other_theme", "light")
            return r
    """,
    "controls/cookie_dynamic_name.py": """
        def display(cookie_name):
            r = HttpResponse("ready")
            r.set_cookie(cookie_name, "light")
            return r
    """,
    "controls/cookie_local_domain.py": """
        def display():
            r = HttpResponse("ready")
            r.set_cookie("display_theme", "light", domain=".preview.localhost")
            return r
    """,
    "controls/cookie_expiration_only.py": """
        def display():
            r = HttpResponse("ready")
            r.set_cookie("display_theme", "", max_age=0)
            return r
    """,
    "controls/cookie_mutated_alias.py": """
        def display(callback):
            r = HttpResponse("ready")
            alias = r
            alias.set_cookie = callback
            r.set_cookie("display_theme", "light")
            return r
    """,
    "controls/cookie_rebound_response.py": """
        def display(create_response):
            r = HttpResponse("ready")
            r = create_response()
            r.set_cookie("display_theme", "light")
            return r
    """,
    "controls/cookie_invalid_mode.py": """
        def display():
            r = HttpResponse("ready")
            r.set_cookie("display_theme", "light", samesite="local")
            return r
    """,
    "controls/cookie_unit_case.py": """
        from django.test import SimpleTestCase
        class CookieTest(SimpleTestCase):
            def test_cookie(self):
                r = HttpResponse("ready")
                r.set_cookie("display_theme", "light")
    """,
    "controls/tests/nondeployment.py": """
        def example():
            r = HttpResponse("ready")
            r.set_cookie("display_theme", "light")
            return r
    """,
    "other_scope/production.py": """
        def display():
            r = HttpResponse("ready")
            r.set_cookie("display_theme", "light")
            return r
    """,
}


def policy(groups):
    return {"artifactChecks": {"djangoResponseCookies": [
        {
            "paths": ["controls/*.py", "controls/tests/*.py", "pinned/*.py"],
            "cookieNames": [NAME, "hello"],
            "checks": flags,
        }
        for flags in groups
    ]}}


def exact_findings(run):
    result = []
    for rule, path, line, message in run["all_findings"]:
        if rule == RULE:
            flag = message.removeprefix("Set ").split(" ", 1)[0].split("=", 1)[0]
            result.append([path, line, REPORT_FLAGS[flag]])
    return sorted(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--detector-commit", required=True)
    parser.add_argument("--expect-native", action="store_true")
    args = parser.parse_args()
    if args.expect_native:
        os.environ["AUTOREVIEW_FIXTURE_RULE_IDS"] = RULE
    with args.cli.open("rb") as stream:
        digest = file_digest(stream, "sha256").hexdigest()
    replay.UPSTREAM = {fixtures.COOKIE: replay.UPSTREAM[fixtures.COOKIE]}
    replay.PROBES = tuple(probe for probe in fixtures.PROBES if probe[0] == fixtures.COOKIE)
    with tempfile.TemporaryDirectory(prefix="autoreview-django-cookie-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        replay.git(repo, "init", "-q")
        replay.put(repo, "requirements.txt", "Django==5.2\n")
        replay.put(repo, "templates/display.html", "<p>Ready</p>\n")
        base = replay.commit(repo, "Fixture dependency and template")
        pinned, controls = replay.stage(repo, args.upstream)
        expected = [
            [path, control["target_line"], flag]
            for path, control in controls.items()
            for flag in EXISTING_POSITIVES.get(Path(path).stem, ())
        ]
        for path, body in EXTRA.items():
            source = fixtures.RESPONSE_BASE + dedent(body).lstrip("\n")
            ast.parse(source, filename=path)
            replay.put(repo, path, source)
            for number, line in enumerate(source.splitlines(), 1):
                expected.extend(
                    [path, number, flag]
                    for flag in line.partition(" # ")[2].split()
                    if flag in FLAGS
                )
        head = replay.commit(repo, "Pinned cookie rule and scoped controls")
        cases = {"policy_off": replay.observe(args.cli, repo, output, base, head)}
        if args.expect_native:
            for label, configured in (
                ("policy_on", (FLAGS[:1], FLAGS[1:])),
                ("secure_only", (FLAGS[:1],)),
                ("http_only_only", (FLAGS[1:2],)),
                ("same_site_only", (FLAGS[2:],)),
            ):
                replay.put(repo, ".autoreview/config.yaml", json.dumps(policy(configured)) + "\n")
                head = replay.commit(repo, f"Configure scope for {label}")
                result = replay.observe(args.cli, repo, output, base, head)
                checks = {flag for group in configured for flag in group}
                wanted = sorted(finding for finding in expected if finding[2] in checks)
                assert exact_findings(result) == wanted, {
                    "mode": label, "expected": wanted, "observed": exact_findings(result)
                }
                cases[label] = result
    assert not exact_findings(cases["policy_off"]), cases["policy_off"]
    print(json.dumps({
        "detector_commit": args.detector_commit,
        "cli_sha256": digest,
        "semgrep_pin": replay.PIN,
        "pinned": pinned,
        "controls": controls,
        "supplemental_controls": sorted(EXTRA),
        "expected_policy_on": sorted(expected),
        "cases": {
            label: {
                "exact_findings": exact_findings(run),
                "analysis_coverage": run["coverage"],
                "fixture_head": run["fixture_head"],
            }
            for label, run in cases.items()
        },
    }, indent=2))


if __name__ == "__main__":
    main()
