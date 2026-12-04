"""Static AutoReview replay for authored Django and Flask JSON responses."""

import argparse
import ast
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ARCHIVE = "e9f442180a58e6a2d016c138aa1f057f3240bb2f"
ARCHIVE_SHA256 = "8fe0a5730e45eb12fcc421e8b260cc801b003a16584349984473c89980050ea1"
DJANGO = "django-manual-json-response"
FLASK = "python-flask-json-text-response"
DEFINITIONS = {
    "use-json-response": "python/django/best-practice/json_response",
    "use-jsonify": "python/flask/best-practice/use-jsonify",
}
CONTROLS = {
    "controls/django_views.py": """from django.core.serializers.json import DjangoJSONEncoder
from django.http import HttpResponse as Reply, JsonResponse
from json import dumps as encode

def legacy_keyword(payload):
    data = encode(payload)
    return Reply(data, content_type="Application/JSON; charset=utf-8", status=202)

def explicit_type_in_headers(payload):
    data = encode(payload)
    return Reply(data, status=202, headers={"content-type": "application/json", "X-Report": "summary"})

def private_header_map(payload):
    headers = {"Content-Type": "application/json"}
    data = encode(payload)
    return Reply(data, content_type=None, headers=headers)

def alias_of_private_headers(payload):
    original = {"Content-Type": "application/json"}
    headers = original
    return Reply(encode(payload), headers=headers)

def different_media(payload):
    return Reply(encode(payload), headers={"Content-Type": "text/plain"})

def problem_details(payload):
    return Reply(encode(payload), headers={"Content-Type": "application/problem+json"})

def mutate_headers(payload):
    headers = {"Content-Type": "application/json"}
    headers["Content-Type"] = "text/plain"
    return Reply(encode(payload), headers=headers)

def escaped_headers(payload, customize):
    headers = {"Content-Type": "application/json"}
    customize(headers)
    return Reply(encode(payload), headers=headers)

def duplicate_header_spelling(payload):
    headers = {"Content-Type": "application/json", "content-type": "text/plain"}
    return Reply(encode(payload), headers=headers)

def conflicting_sources(payload):
    return Reply(encode(payload), content_type="application/json",
                 headers={"Content-Type": "text/plain"})

def unknown_headers(payload, headers):
    return Reply(encode(payload), headers=headers)

def json_constructor(payload):
    return JsonResponse(payload, safe=False)

def unlabeled_body(payload):
    return Reply(encode(payload))

def specialized_encoding(payload):
    return Reply(encode(payload, cls=DjangoJSONEncoder, separators=(",", ":")),
                 content_type="application/json")

def unrelated_serializer(payload, encode):
    return Reply(encode(payload), headers={"Content-Type": "application/json"})
""",
    "controls/flask_views.py": """from json import dumps as encode
from flask import Blueprint, Flask, Response, current_app as current, jsonify
from flask.json import dumps as provider_dumps

app = Flask(__name__)
unmounted = Blueprint("spare", __name__)

@app.get("/stdlib")
def stdlib_serialization():
    body = encode({"ok": True}, separators=(",", ":"))
    return body, 202, {"X-Report": "summary"}

@app.get("/stock-app")
def direct_app_provider():
    return app.json.dumps({"ok": True})

@app.get("/stock-helper")
def framework_helper():
    return provider_dumps({"ok": True})

@app.get("/current-app")
def current_app_provider():
    body = current.json.dumps({"ok": True})
    return body

@app.get("/flask-response")
def default_response_wrapper():
    return Response(provider_dumps({"ok": True}), status=202)

@app.get("/typed")
def explicit_json_header():
    headers = {"Content-Type": "application/json"}
    return provider_dumps({"ok": True}), 202, headers

@app.get("/typed-wrapper")
def explicit_json_media():
    return Response(current.json.dumps({"ok": True}), mimetype="application/json")

@app.get("/text")
def intentional_text():
    return provider_dumps({"ok": True}), {"Content-Type": "text/plain"}

@app.get("/unknown")
def unknown_headers():
    return provider_dumps({"ok": True}), 202, report_headers()

@app.get("/jsonified")
def using_jsonify():
    return jsonify(ok=True)

@app.get("/plain-dict")
def using_automatic_json():
    return {"ok": True}

@unmounted.get("/spare")
def unrelated_blueprint():
    return current.json.dumps({"ok": True})

def utility_only():
    return provider_dumps({"ok": True})

@app.get("/shadow")
def shadowed_serializer():
    provider_dumps = custom_report_serializer()
    return provider_dumps({"ok": True})
""",
    "controls/flask_provider.py": """from flask import Flask, current_app
from flask.json import dumps
from flask.json.provider import DefaultJSONProvider

class CompactJSON(DefaultJSONProvider):
    def dumps(self, obj, **kwargs):
        kwargs.setdefault("ensure_ascii", False)
        return super().dumps(obj, **kwargs)

custom = Flask(__name__)
custom.json = CompactJSON(custom)

@custom.get("/helper")
def custom_helper():
    return dumps({"ok": True})

@custom.get("/proxy")
def custom_proxy():
    return current_app.json.dumps({"ok": True})

@custom.get("/owner")
def custom_owner():
    return custom.json.dumps({"ok": True})
""",
    "shadow/json.py": """def dumps(value):
    return "a format this project owns"
""",
    "shadow/django_views.py": """import json
from django.http import HttpResponse

def common_dashboard():
    return HttpResponse(json.dumps({"ok": True}), content_type="application/json")
""",
    "shadow/flask_views.py": """import json
from flask import Flask

app = Flask(__name__)

@app.get("/dashboard")
def common_dashboard():
    return json.dumps({"ok": True})
""",
}
DJANGO_HEADER_EDGES_PATH = "controls/django_header_bindings.py"
DJANGO_HEADER_EDGES = """from django.http import HttpResponse
from json import dumps

def unrelated_keyword_label(load_report):
    headers = {"Content-Type": "application/json"}
    payload = load_report(headers=True)
    return HttpResponse(dumps(payload), headers=headers)

def actual_reference_in_keyword_value(payload, configure):
    headers = {"Content-Type": "application/json"}
    configure(headers=headers)
    return HttpResponse(dumps(payload), headers=headers)

def assignment_to_member_is_not_an_initializer(payload):
    headers = {"Content-Type": "text/plain"}
    headers["X-Metadata"] = {"Content-Type": "application/json"}
    return HttpResponse(dumps(payload), headers=headers)

def loop_can_mutate_the_aliased_original(payload, attempts, observe):
    original = {"Content-Type": "application/json"}
    for attempt in attempts:
        headers = original
        observe(HttpResponse(dumps(payload), headers=headers))
        headers["Content-Type"] = "text/plain"
"""
FLASK_CONTEXT_CONTROLS = {
    "controls/flask_context_overrides.py": """from flask import Flask, current_app
from flask.json import dumps

primary = Flask(__name__)
other = Flask("other")

@primary.get("/nested")
def different_app_context():
    with other.app_context():
        return current_app.json.dumps({"ok": True})

@primary.get("/pushed")
def explicitly_pushed_app():
    context = other.app_context()
    context.push()
    return dumps({"ok": True})
""",
    "controls/flask_ambiguous_apps.py": """from flask import Blueprint, Flask, current_app
from flask.json import dumps

first = Flask("first")
second = Flask("second")
shared = Blueprint("shared", __name__)

@first.get("/direct")
@second.get("/direct")
def shared_view():
    return current_app.json.dumps({"ok": True})

@shared.get("/blueprint")
def shared_blueprint():
    return dumps({"ok": True})

first.register_blueprint(shared)
second.register_blueprint(shared)
""",
    "controls/flask_escaped_app_provider.py": """from flask import Flask
from flask.json import dumps
from .extensions import configure_provider

app = Flask(__name__)
provider = app.json
configure_provider(provider)

@app.get("/escaped")
def served():
    return dumps({"ok": True})
""",
    "controls/flask_escaped_proxy_provider.py": """from flask import Flask, current_app as proxy
from flask.json import dumps
from .extensions import configure_provider

app = Flask(__name__)

def setup_provider():
    configure_provider(proxy.json)

@app.get("/escaped")
def served():
    return dumps({"ok": True})
""",
    "controls/flask_replaced_proxy_provider.py": """from flask import Flask, current_app as proxy
from flask.json import dumps

app = Flask(__name__)

def replace_provider(provider):
    proxy.json = provider

@app.get("/replaced")
def served():
    return dumps({"ok": True})
""",
}


def git(repo, env, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "maintenance.auto=false", "-c", "gc.auto=0",
         "-c", "user.name=Fixture Replay", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        env=env, capture_output=True, check=True, timeout=15,
    ).stdout


def put(repo, path, source):
    if path.endswith(".py"):
        ast.parse(source, filename=path)
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source)


def commit(repo, env, title):
    git(repo, env, "add", "--all")
    git(repo, env, "commit", "-qm", title)
    return git(repo, env, "rev-parse", "HEAD").decode().strip()


def stage(repo, env, upstream):
    evidence = {}
    hashes = {}
    for rule, stem in DEFINITIONS.items():
        definition = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, env, "show", f"{PIN}:{stem}.py")
        assert re.search(rb"^\s*- id: " + rule.encode() + rb"\s*$", definition, re.M)
        path = f"pins/{stem.rsplit('/', 1)[-1]}.py"
        put(repo, path, source)
        hashes[path] = sha256(source).hexdigest()
        markers = {"ruleid": [], "ok": []}
        for line, text in enumerate(source.decode().splitlines(), 1):
            if match := re.fullmatch(rf"\s*#\s*(ruleid|ok):\s*{rule}\s*", text):
                markers[match[1]].append(line + 1)
        evidence[rule] = {"definition": f"{stem}.yaml", "source": f"{stem}.py",
                          "fixture": path, "markers": markers,
                          "definition_sha256": sha256(definition).hexdigest()}
    for path, source in CONTROLS.items():
        put(repo, path, source.encode())
        hashes[path] = sha256(source.encode()).hexdigest()
    return evidence, dict(sorted(hashes.items()))


def observe(cli, repo, report, env, base, head, expected_coverage):
    rules = {DJANGO, FLASK}
    child_env = dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(rules)),
                     XDG_CACHE_HOME=str(report.parent / "cache"))
    process = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
         "--report-json", report],
        cwd=repo, env=child_env, capture_output=True, timeout=40,
    )
    assert report.is_file(), process.stderr.decode()
    result = json.loads(report.read_bytes())
    assert result["target"]["commits"] == {"base": base, "head": head}
    coverage = result.get("analysisCoverage", [])
    assert process.returncode == int(bool(expected_coverage)) and coverage == expected_coverage, (
        coverage, process.stderr.decode()
    )
    hits = []
    for finding in result["findings"]:
        rule = finding["source"].get("ruleId")
        if rule not in rules:
            continue
        primary = finding["location"]
        related = sorted([loc["path"], loc["range"]["startLine"]]
                         for loc in finding.get("relatedLocations") or [])
        hits.append([rule, primary["path"], primary["range"]["startLine"], related])
    return sorted(hits), coverage


def candidate_findings(baseline, django_headers, json_shadow_fixed, flask_context):
    hits = baseline
    if django_headers:
        path = "controls/django_views.py"
        hits = [hit for hit in hits if hit[:3] != [DJANGO, path, 44]]
        hits.extend([
            [DJANGO, path, 10, [[path, 11]]],
            [DJANGO, path, 15, [[path, 14], [path, 16]]],
            [DJANGO, path, 21, [[path, 19], [path, 21]]],
            [DJANGO, DJANGO_HEADER_EDGES_PATH, 7,
             [[DJANGO_HEADER_EDGES_PATH, 5], [DJANGO_HEADER_EDGES_PATH, 7]]],
        ])
    if json_shadow_fixed:
        hits = [hit for hit in hits if hit[1] not in {"shadow/django_views.py", "shadow/flask_views.py"}]
    if flask_context:
        path = "controls/flask_views.py"
        hits = hits + [
            [FLASK, path, 19, [[path, 5], [path, 17]]],
            [FLASK, path, 24, [[path, 5], [path, 21], [path, 23]]],
            [FLASK, path, 28, [[path, 5], [path, 26]]],
        ]
    return sorted(hits)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda name: Path(name).resolve(strict=True))
    parser.add_argument("upstream", type=lambda name: Path(name).resolve(strict=True))
    parser.add_argument("--expected", type=Path)
    parser.add_argument("--candidate-commit")
    parser.add_argument("--candidate-sha")
    parser.add_argument("--candidate-django-headers", action="store_true")
    parser.add_argument("--json-shadow-fixed", action="store_true")
    parser.add_argument("--candidate-flask-context", action="store_true")
    args = parser.parse_args()
    candidate = args.candidate_django_headers or args.json_shadow_fixed or args.candidate_flask_context
    with args.cli.open("rb") as file:
        checksum = file_digest(file, "sha256").hexdigest()
    if not candidate:
        assert checksum == ARCHIVE_SHA256, checksum
    if args.candidate_sha:
        assert candidate and checksum == args.candidate_sha, checksum
    env = dict(os.environ, GIT_CONFIG_COUNT="2",
               GIT_CONFIG_KEY_0="maintenance.auto", GIT_CONFIG_VALUE_0="false",
               GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    with tempfile.TemporaryDirectory(prefix="autoreview-python-json-responses-") as folder:
        stage_dir = Path(folder)
        repo = stage_dir / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", b"Static JSON response provenance fixtures\n")
        base = commit(repo, env, "Prepare JSON response fixture baseline")
        pins, hashes = stage(repo, env, args.upstream)
        additional = {}
        if args.candidate_django_headers:
            additional[DJANGO_HEADER_EDGES_PATH] = DJANGO_HEADER_EDGES
        if args.candidate_flask_context:
            additional.update(FLASK_CONTEXT_CONTROLS)
        additional_hashes = {}
        for path, source in additional.items():
            data = source.encode()
            put(repo, path, data)
            additional_hashes[path] = sha256(data).hexdigest()
        hashes.update(additional_hashes)
        head = commit(repo, env, "Stage exact and authored JSON response controls")
        expected_coverage = []
        if args.candidate_flask_context:
            expected_coverage = [{
                "analyzer": "dataflow",
                "reason": "unsupported_python_flow",
                "scope": "function",
                "path": "controls/flask_context_overrides.py",
                "line": 9,
                "rule": "python-flask-request-to-html-response",
                "detail": "Python dataflow cannot analyze with_statement in this function.",
            }]
        hits, coverage = observe(
            args.cli, repo, stage_dir / "report.json", env, base, head, expected_coverage
        )
    receipt = {"archive_commit": ARCHIVE, "archive_sha256": checksum, "semgrep_pin": PIN,
               "pins": pins, "source_sha256": hashes, "exact_findings": hits,
               "analysis_coverage": coverage}
    if args.candidate_commit:
        assert candidate and re.fullmatch(r"[0-9a-f]{40}", args.candidate_commit)
        receipt["candidate_commit"] = args.candidate_commit
    expected_path = args.expected
    if candidate and expected_path is None:
        expected_path = Path(__file__).with_name("baseline.json")
    if expected_path:
        expected = json.loads(expected_path.read_bytes())
        if candidate:
            expected["archive_sha256"] = checksum
            expected["analysis_coverage"] = expected_coverage
            if args.candidate_commit:
                expected["candidate_commit"] = args.candidate_commit
            expected["source_sha256"].update(additional_hashes)
            expected["exact_findings"] = candidate_findings(
                expected["exact_findings"], args.candidate_django_headers, args.json_shadow_fixed,
                args.candidate_flask_context,
            )
        assert receipt == expected, {"expected": expected, "actual": receipt}
    if candidate:
        receipt["candidate_sha256"] = receipt.pop("archive_sha256")
        receipt["baseline_archive_commit"] = receipt.pop("archive_commit")
        receipt["django_headers"] = args.candidate_django_headers
        receipt["json_shadow_fixed"] = args.json_shadow_fixed
        receipt["flask_context"] = args.candidate_flask_context
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
