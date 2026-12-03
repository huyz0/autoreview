"""Replay seven pinned Pyramid cookie definitions using the exact policy rule ID."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
SOURCE = "python/pyramid/audit"
RULE = "python-pyramid-cookie-policy"
CHECKS = ("secure", "httpOnly", "sameSite", "authTktSameSite")
FIXTURES = (
    ("authtkt-cookie-samesite", "authTktSameSite", (9, 14), True),
    ("set-cookie-httponly-unsafe-default", "httpOnly", (11, 19), False),
    ("set-cookie-httponly-unsafe-value", "httpOnly", (12, 21), True),
    ("set-cookie-samesite-unsafe-default", "sameSite", (11, 20), False),
    ("set-cookie-samesite-unsafe-value", "sameSite", (11, 21), True),
    ("set-cookie-secure-unsafe-default", "secure", (11, 20), False),
    ("set-cookie-secure-unsafe-value", "secure", (12, 21), True),
)

CONTROL_PATH = "production/controls/cookies.py"
CONTROL = """from pyramid.authentication import AuthTktAuthenticationPolicy as Ticket
from pyramid.httpexceptions import HTTPFound as Redirect
from pyramid.request import Request
from pyramid.response import Response as PyramidResponse
from pyramid.view import view_config as route
from unrelated import Response as OtherResponse

@route(route_name="sign_in")
def cookie_controls(request):
    response = request.response
    response.set_cookie("session", "opaque")  # expected secure httpOnly sameSite
    response.set_cookie(
        "session",
        "opaque",
        secure=False,  # expected secure
        httponly=False,  # expected httpOnly
        samesite=None,  # expected sameSite
    )
    response.set_cookie("session", "opaque", secure=True, httponly=True, samesite="nOnE")  # expected sameSite
    response.set_cookie("session", "opaque", secure=True, httponly=True, samesite="sTrIcT")
    response.set_cookie("session", "opaque", None, "/", None, True, True, samesite="lAx")
    response.set_cookie("session", "opaque", None, "/", None, True, True, None, None, False, "lax")
    response.set_cookie("old_session", value=None)
    response.delete_cookie("old_session")
    return response

def dynamic_options(request: Request, flags, secure, http_only, same_site):
    response = request.response
    response.set_cookie("session", "opaque", **flags)
    response.set_cookie("session", "opaque", secure=secure, httponly=http_only, samesite=same_site)
    return response

def redirect():
    response = Redirect(location="/signed-in")
    response.set_cookie("session", "opaque", httponly=True, samesite="Lax")  # expected secure
    return response

def direct_response():
    response = PyramidResponse()
    alias = response
    alias.set_cookie("session", "opaque", secure=True, httponly=False, samesite="Lax")  # expected httpOnly
    return response

def rebound_response():
    alias = PyramidResponse()
    alias = OtherResponse()
    alias.set_cookie("unrelated", "opaque")

def unrelated_response():
    response = OtherResponse()
    alias = response
    alias.set_cookie("unrelated", "opaque")
    return response

def ticket_controls(signing_key, same_site):
    return (
        Ticket(signing_key, secure=True, http_only=True),
        Ticket(signing_key, secure=True, http_only=True, samesite="Strict"),
        Ticket(signing_key, secure=True, http_only=True, samesite=same_site),
        Ticket(signing_key, secure=True, http_only=True, samesite=None),  # expected authTktSameSite
    )
"""
OUTSIDE = {
    "development/local_http.py": """from pyramid.response import Response
def login():
    response = Response()
    response.set_cookie("local_token", "development", secure=False, httponly=True, samesite="Lax")
    return response
""",
    "production/approved_cross_site/relay.py": """from pyramid.response import Response
def relay():
    response = Response()
    response.set_cookie("relay", "opaque", secure=True, httponly=True, samesite="None")
    return response
""",
}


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


def write_fixtures(repo, upstream):
    evidence, expected = [], {check: {} for check in CHECKS}
    for name, check, anchors, has_fixed in FIXTURES:
        upstream_id = f"pyramid-{name}"
        definition = f"{SOURCE}/{name}.yaml"
        rule = git(upstream, "show", f"{PIN}:{definition}")
        assert f"id: {upstream_id}".encode() in rule
        snapshots = []
        for fixed in (False, True) if has_fixed else (False,):
            filename = f"{name}{'.fixed' if fixed else ''}.py"
            source = f"{SOURCE}/{filename}"
            data = git(upstream, "show", f"{PIN}:{source}")
            positive_lines = [
                line + 1 for line, content in enumerate(data.decode().splitlines(), 1)
                if f"ruleid: {upstream_id}" in content
            ]
            assert positive_lines == list(anchors), (source, positive_lines, anchors)
            path = f"production/pinned/{check}/{filename}"
            write(repo, path, data)
            if not fixed:
                expected[check][path] = positive_lines
            snapshots.append({
                "path_at_pin": source,
                "replay_path": path,
                "sha256": hashlib.sha256(data).hexdigest(),
                "fixed_copy": fixed,
                "expected_native_lines": [] if fixed else positive_lines,
            })
        evidence.append({
            "path_at_pin": definition,
            "upstream_rule_id": upstream_id,
            "definition_sha256": hashlib.sha256(rule).hexdigest(),
            "check": check,
            "fixtures": snapshots,
        })

    write(repo, CONTROL_PATH, CONTROL.encode())
    for line, content in enumerate(CONTROL.splitlines(), 1):
        _, marked, checks = content.partition("# expected ")
        if marked:
            for check in checks.split():
                expected[check].setdefault(CONTROL_PATH, []).append(line)
    for path, content in OUTSIDE.items():
        write(repo, path, content.encode())
    return evidence, expected


def replay(cli, repo, output, base, label, policies):
    config = {"artifactChecks": {"pyramidCookies": policies}} if policies else {}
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
    hits, messages = {}, {}
    for finding in report["findings"]:
        if finding["source"].get("ruleId") == RULE:
            location = finding["location"]
            path, line = location["path"], location["range"]["startLine"]
            hits.setdefault(path, []).append(line)
            messages.setdefault((path, line), []).append(finding["message"])
    assert all(len(entries) == len(set(entries)) for entries in messages.values()), messages.keys()
    return {
        "case": label,
        "fixture_commit": head,
        "scopes": policies,
        "exact_native_hits": {path: sorted(lines) for path, lines in hits.items()},
    }


def case_matrix(expected):
    yield "policy off", [], {}
    combined = {}
    pinned_scopes = []
    for check in CHECKS:
        pinned = {"paths": [f"production/pinned/{check}/*.py"], "checks": [check]}
        pinned_scopes.append(pinned)
        yield f"{check} only", [pinned, {"paths": [CONTROL_PATH], "checks": [check]}], expected[check]
        for path, lines in expected[check].items():
            combined.setdefault(path, []).extend(lines)
    yield "all four checks", [
        *pinned_scopes,
        {"paths": [CONTROL_PATH], "checks": list(CHECKS)},
    ], {path: sorted(lines) for path, lines in combined.items()}
    yield "wrong path", [{"paths": ["other/**/*.py"], "checks": list(CHECKS)}], {}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("upstream", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("detector_commit")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-pyramid-cookie-policy-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        evidence, expected = write_fixtures(repo, args.upstream)
        cases = []
        for label, policies, wanted in case_matrix(expected):
            case = replay(args.cli, repo, output, base, label, policies)
            assert case["exact_native_hits"] == wanted, (case, wanted)
            cases.append(case)
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": args.detector_commit,
        "cli_sha256": hashlib.sha256(args.cli.read_bytes()).hexdigest(),
        "native_rule_id": RULE,
        "upstream_mappings": evidence,
        "controls": [CONTROL_PATH, *OUTSIDE],
        "official_sources": [
            "https://docs.pylonsproject.org/projects/pyramid/en/latest/api/authentication.html",
            "https://docs.pylonsproject.org/projects/pyramid/en/latest/_modules/pyramid/response.html",
            "https://docs.pylonsproject.org/projects/pyramid/en/latest/_modules/webob/response.html#Response.set_cookie",
            "https://docs.pylonsproject.org/projects/pyramid/en/latest/_modules/webob/cookies.html",
            "https://raw.githubusercontent.com/Pylons/webob/main/src/webob/response.py",
        ],
        "semantic_notes": [
            ("An omitted WebOb response flag uses False for Secure and HttpOnly and sends no SameSite attribute. "
             "Pyramid AuthTkt uses Lax when omitted, and explicit Python None disables it."),
            ("The shipped policy accepts case-insensitive Lax and Strict. WebOb accepts a string None with "
             "Secure for cross-site cookies, and the repository leaves the authorized cross-site path outside scope."),
            ("The published release API and development source have different late positional SameSite slots. "
             "The replay leaves late positional calls unresolved and verifies stable positions for Secure and HttpOnly."),
            ("A bound Pyramid response that deletes cookies via value=None is clean. Unknown kwargs, runtime "
             "flag values, unrelated response types, and local HTTP outside the opted-in path remain quiet."),
        ],
        "cases": cases,
    }, indent=2))


if __name__ == "__main__":
    main()
