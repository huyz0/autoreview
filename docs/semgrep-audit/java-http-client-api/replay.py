"""Run exact static replay for pinned Java HTTP client mappings and local controls."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
SOURCE = "problem-based-packs/insecure-transport"
APACHE = "java-apache-httpclient-cleartext-request"
CLIENT = "java-jdk-httpclient-cleartext-request"
CONNECTION = "java-jdk-httpurlconnection-cleartext-request"
SPRING = "java-spring-resttemplate-cleartext-request"
UNIREST = "java-unirest-cleartext-request"
RULES = APACHE, CLIENT, CONNECTION, SPRING, UNIREST
FIXTURES = (
    ("java-stdlib", "http-components-request", APACHE,
     ("org.apache.http.impl.client.CloseableHttpClient",
      "org.apache.http.impl.client.HttpClients", "org.apache.http.client.methods.HttpGet",
      "org.apache.http.client.methods.HttpPost", "org.apache.http.client.methods.CloseableHttpResponse")),
    ("java-stdlib", "httpclient-http-request", CLIENT,
     ("java.net.URI", "java.net.Authenticator", "java.net.InetSocketAddress",
      "java.net.ProxySelector", "java.net.http.HttpClient", "java.net.http.HttpClient.Redirect",
      "java.net.http.HttpClient.Version", "java.net.http.HttpRequest",
      "java.net.http.HttpRequest.BodyPublishers", "java.net.http.HttpResponse",
      "java.net.http.HttpResponse.BodyHandlers", "java.nio.file.Paths", "java.time.Duration")),
    ("java-stdlib", "httpget-http-request", APACHE, ()),
    ("java-stdlib", "httpurlconnection-http-request", CONNECTION,
     ("java.io.IOException", "java.io.InputStream", "java.net.URL",
      "java.net.HttpURLConnection", "java.net.URLConnection")),
    ("java-spring", "spring-http-request", SPRING,
     ("java.net.URI", "org.springframework.web.client.RestTemplate",
      "org.springframework.http.HttpEntity", "org.springframework.http.HttpMethod",
      "org.springframework.http.ResponseEntity")),
    ("java-stdlib", "unirest-http-request", None, ("kong.unirest.core.Unirest",)),
)
RAW_HITS = {"upstream/raw/httpget-http-request.java": {APACHE: [13, 20]}}
BOUND_HITS = {
    **RAW_HITS,
    "upstream/bound/http-components-request.java": {APACHE: [11, 18, 24]},
    "upstream/bound/httpclient-http-request.java": {CLIENT: [19, 32, 48, 67, 82, 96]},
    "upstream/bound/httpurlconnection-http-request.java": {CONNECTION: [9, 20, 31]},
    "upstream/bound/spring-http-request.java": {SPRING: [10, 17, 62]},
}
CONTROL_HITS = {
    "controls/ApacheRequests.java": {APACHE: [10, 13]},
    "controls/JdkRequests.java": {CLIENT: [14, 25], CONNECTION: [38, 43]},
    "controls/SpringRequests.java": {SPRING: [11, 41]},
}


def hash_bytes(value):
    return hashlib.sha256(value).hexdigest()


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def write(repo, relative, data):
    path = repo / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def commit(repo, label):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", label)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def build_fixtures(repo, upstream, normalize):
    evidence = []
    for family, rule, native, imports in FIXTURES:
        stem = f"{SOURCE}/{family}/{rule}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, "show", f"{PIN}:{stem}.java")
        assert f"id: {rule}".encode() in definition, stem
        path = f"upstream/raw/{rule}.java"
        item = {
            "upstream_definition": f"{stem}.yaml",
            "upstream_fixture": f"{stem}.java",
            "definition_sha256": hash_bytes(definition),
            "raw_sha256": hash_bytes(source),
            "upstream_rule_id": rule,
            "native_rule_id": native,
            "raw_path": path,
            "upstream_marker_anchors": [
                number + 1 for number, line in enumerate(source.decode().splitlines(), 1)
                if re.search(r"// ruleid:\s*" + re.escape(rule) + r"\s*$", line)
            ],
            "upstream_ok_anchors": [
                number + 1 for number, line in enumerate(source.decode().splitlines(), 1)
                if re.search(r"// ok:\s*" + re.escape(rule) + r"\s*$", line)
            ],
        }
        if normalize and imports:
            prefix = "".join(f"import {name};\n" for name in imports).encode()
            path = f"upstream/bound/{rule}.java"
            render = prefix + source
            if rule == "unirest-http-request":
                assert render.count(b"            queryString(") == 2
                render = render.replace(b"            queryString(", b"            .queryString(")
                item["syntax_repairs_at_raw_lines"] = [15, 35]
            item.update(bound_path=path, prepended_imports=list(imports),
                        bound_sha256=hash_bytes(render))
        else:
            render = source
        write(repo, path, render)
        evidence.append(item)
    return evidence


def empty_base(repo):
    git(repo, "init", "-q")
    return commit(repo, "Empty fixture base")


def run_diff(cli, repo, output, label, base):
    head = commit(repo, label)
    report = output / "report.json"
    report.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--aspects", "security", "--static-only", "--report-json", report],
        cwd=repo,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(RULES),
                 XDG_CACHE_HOME=str(output / "cache")),
        capture_output=True,
    )
    assert report.is_file(), run.stderr.decode(errors="replace")
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    coverage = data.get("analysisCoverage", [])
    if label == "unaltered pinned fixtures":
        known = {("call-sequence", "entry_package_unresolved", "java-completable-future-unobserved"),
                 ("call-sequence", "entry_package_unresolved", "java-discarded-objects-comparison"),
                 ("call-sequence", "jvm_taint_entry_package_unresolved", None),
                 ("dataflow", "syntax_errors", None)}
        assert len(coverage) == len(known), coverage
        assert {(item["analyzer"], item["reason"], item.get("rule")) for item in coverage} == known
        assert all(item["path"] == "upstream/raw/unirest-http-request.java" for item in coverage)
    else:
        assert not coverage, coverage
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode())
    hits = {}
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        assert rule in RULES, finding
        location = finding["location"]
        hits.setdefault(location["path"], {}).setdefault(rule, []).append(location["range"]["startLine"])
    return {
        "case": label,
        "fixture_commit": head,
        "analysis_coverage": coverage,
        "exact_native_hits": {
            path: {rule: sorted(lines) for rule, lines in rules.items()}
            for path, rules in hits.items()
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("detector_commit")
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--candidate", action="store_true")
    args = parser.parse_args()
    bound_hits, control_hits = BOUND_HITS, CONTROL_HITS
    if args.candidate:
        bound_hits = {**BOUND_HITS, "upstream/bound/unirest-http-request.java": {UNIREST: [10, 18]}}
        control_hits = {
            "controls/ApacheRequests.java": {APACHE: [10, 13, 16, 24, 30]},
            "controls/JdkRequests.java": {CLIENT: [14, 25, 29, 34], CONNECTION: [38, 43, 45]},
            "controls/SpringRequests.java": {SPRING: [11, 31, 41]},
            "controls/UnirestRequests.java": {UNIREST: [7, 14]},
        }
    with tempfile.TemporaryDirectory(prefix="autoreview-java-http-") as directory:
        output = Path(directory)
        receipt = []
        evidence = []
        controls = {}
        for index, (label, expected) in enumerate((
            ("unaltered pinned fixtures", RAW_HITS),
            ("pinned fixtures with explicit API bindings", bound_hits),
            ("authored API-contract controls", control_hits),
        )):
            repo = output / str(index)
            repo.mkdir()
            base = empty_base(repo)
            if index != 2:
                evidence = build_fixtures(repo, args.upstream, normalize=index == 1)
            else:
                for path in sorted(Path(__file__).resolve().parent.glob("*.java")):
                    source = path.read_bytes()
                    relative = f"controls/{path.name}"
                    write(repo, relative, source)
                    controls[relative] = hash_bytes(source)
            case = run_diff(args.cli, repo, output, label, base)
            assert case["exact_native_hits"] == expected, (case, expected)
            receipt.append(case)
    result = json.dumps({"semgrep_pin": PIN, "detector_commit": args.detector_commit,
                         "cli_sha256": hash_bytes(args.cli.read_bytes()),
                         "fixtures": evidence, "control_sha256": controls, "cases": receipt}, indent=2) + "\n"
    if args.receipt:
        args.receipt.write_text(result)
    else:
        print(result, end="")


if __name__ == "__main__":
    main()
