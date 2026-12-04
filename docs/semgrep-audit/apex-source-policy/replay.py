"""Replay path-scoped Apex package and callout policies."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
GLOBAL = "apex-global-visibility-disallowed"
SHARING = "apex-class-sharing-mode-required"
NAMED = "apex-authorized-callout-requires-named-credential"
RULES = {
    GLOBAL: "apexNoGlobalPaths",
    SHARING: "apexExplicitSharingPaths",
    NAMED: "apexNamedCredentials",
}
FIXTURES = (
    (GLOBAL, "apex/lang/best-practice/ncino/accessModifiers/GlobalAccessModifiers", "global-access-modifiers"),
    (SHARING, "apex/lang/security/ncino/sharing/SpecifySharingLevel", "specify-sharing-level"),
    (NAMED, "apex/lang/security/ncino/endpoints/NamedCredentialsConstantMatch", "named-credentials-constant-match"),
    (NAMED, "apex/lang/security/ncino/endpoints/NamedCredentialsStringMatch", "named-credentials-string-match"),
)
CONTROLS = {
    "PolicyControls.cls": (
        "public inherited sharing class PolicyControls {\n"
        "    global String status;\n"
        "    public class Nested {}\n"
        "    public class KnownException extends System.Exception {}\n"
        "    @isTest global class InternalTest {}\n"
        "    global with sharing class PublishedCandidate {}\n"
        "    public String note = 'global without sharing class';\n"
        "}\n",
        [(GLOBAL, 2), (SHARING, 3), (GLOBAL, 6)],
    ),
    "UnitTest.cls": ("global class UnitTest {}\n", []),
    "binding/Exception.cls": ("public with sharing class Exception {}\n", []),
    "binding/LocalException.cls": ("public class LocalException extends Exception {}\n", [(SHARING, 1)]),
    "CalloutPolicies.cls": (
        "public with sharing class CalloutPolicies {\n"
        "    public void remote(String opaque) {\n"
        "        HttpRequest req = new HttpRequest();\n"
        "        Http sender = new Http();\n"
        "        req.setEndpoint('https://api.example.invalid/path');\n"
        "        req.setHeader('authorization', opaque);\n"
        "        sender.send(req);\n"
        "    }\n"
        "    public void credential(String opaque) {\n"
        "        HttpRequest req = new HttpRequest();\n"
        "        req.setEndpoint('https://api.example.invalid/path');\n"
        "        req.setHeader('Authorization', opaque);\n"
        "        req.setEndpoint('callout:ApprovedService/path');\n"
        "        new Http().send(req);\n"
        "    }\n"
        "    public void unconfigured(String opaque) {\n"
        "        HttpRequest req = new HttpRequest();\n"
        "        req.setHeader('Authorization', opaque);\n"
        "        req.setEndpoint('https://api.example.invalid.other.invalid/path');\n"
        "        new Http().send(req);\n"
        "    }\n"
        "    public void rewritten(String opaque) {\n"
        "        HttpRequest req = new HttpRequest();\n"
        "        req.setHeader('Authorization', opaque);\n"
        "        req.setEndpoint('https://api.example.invalid/path');\n"
        "        configure(req);\n"
        "        new Http().send(req);\n"
        "    }\n"
        "    public void unrelated(String opaque) {\n"
        "        HttpRequest req = new HttpRequest();\n"
        "        HttpRequest other = new HttpRequest();\n"
        "        other.setHeader('Authorization', opaque);\n"
        "        req.setEndpoint('https://api.example.invalid/path');\n"
        "        new Http().send(req);\n"
        "    }\n"
        "    public void empty(String opaque) {\n"
        "        HttpRequest req = new HttpRequest();\n"
        "        req.setHeader('Authorization', opaque);\n"
        "        req.setHeader('Authorization', '');\n"
        "        req.setEndpoint('https://api.example.invalid/path');\n"
        "        new Http().send(req);\n"
        "    }\n"
        "}\n",
        [(NAMED, 6)],
    ),
}


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        capture_output=True, check=True,
    ).stdout


def commit(repo, description):
    git(repo, "add", "-A")
    git(repo, "commit", "--allow-empty", "-qm", description)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def observe(cli, repo, report, base, head):
    report.unlink(missing_ok=True)
    result = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report], cwd=repo, capture_output=True,
    )
    assert report.is_file(), result.stderr.decode()
    payload = json.loads(report.read_bytes())
    coverage = payload.get("analysisCoverage", [])
    assert payload["target"]["commits"]["head"] == head
    assert result.returncode == 0 or (result.returncode == 1 and coverage), result.stderr.decode()
    assert not any(issue.get("path", "").endswith(".cls") and issue.get("reason") == "parse_failed"
                   for issue in coverage), coverage
    actual = []
    for finding in payload["findings"]:
        detector = finding["source"].get("ruleId")
        if detector in RULES:
            site = finding["location"]
            if detector == NAMED:
                assert site["snippet"] == "Explicit Authorization header [redacted]", site
                assert len(finding["relatedLocations"]) == 2, finding
            actual.append((detector, site["path"], site["range"]["startLine"]))
    return sorted(actual)


def replay(cli, upstream, directory):
    repo = directory / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    base = commit(repo, "Empty Apex fixture baseline")
    for folder in ("pinned", "package", "outside", ".autoreview"):
        (repo / folder).mkdir()
    receipts = []
    pinned = {rule: [] for rule in RULES}
    expected = []
    for detector, stem, upstream_rule in FIXTURES:
        source = git(upstream, "show", f"{PIN}:{stem}.cls")
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        assert re.search(rf"^\s*- id: {upstream_rule}\s*$", definition.decode(), re.MULTILINE)
        path = f"pinned/{Path(stem).name}.cls"
        pinned[detector].append(path)
        (repo / path).write_bytes(source)
        markers = {"ruleid": [], "ok": []}
        for line, value in enumerate(source.decode().splitlines(), 1):
            label = re.fullmatch(rf"\s*//\s*(ruleid|ok):\s*{upstream_rule}\s*", value)
            if label:
                markers[label[1]].append(line + 1)
        receipts.append({"fixture": f"{stem}.cls", "fixture_sha256": digest(source),
                         "definition_sha256": digest(definition), "markers": markers})
        expected.extend((detector, path, line) for line in markers["ruleid"])
    for name, (source, findings) in CONTROLS.items():
        for folder in ("package", "outside"):
            path = repo / folder / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source)
        expected.extend((rule, f"package/{name}", line) for rule, line in findings)

    reports = {}
    modes = {"off": (), "visibility": (GLOBAL,), "sharing": (SHARING,),
             "named": (NAMED,), "all": tuple(RULES)}
    for mode, enabled in modes.items():
        if enabled:
            config = ""
            for rule in enabled:
                paths = json.dumps([*pinned[rule], "package/**"])
                if rule == NAMED:
                    config += ("  apexNamedCredentials:\n"
                               f"    - paths: {paths}\n"
                               "      hosts: [www.website.com, api.example.invalid]\n")
                else:
                    config += f"  {RULES[rule]}: {paths}\n"
            (repo / ".autoreview/config.yaml").write_text("artifactChecks:\n" + config)
        head = commit(repo, f"Apex source policy {mode}")
        actual = observe(cli, repo, directory / "report.json", base, head)
        wanted = sorted(finding for finding in expected if finding[0] in enabled)
        assert actual == wanted, {"mode": mode, "actual": actual, "wanted": wanted}
        reports[mode] = actual
    return {"upstream_pin": PIN, "cli_sha256": digest(cli.read_bytes()), "fixtures": receipts,
            "findings": reports, "controls_sha256": {name: digest(source.encode())
                                                   for name, (source, _) in CONTROLS.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="apex-source-policy-") as tmp:
        receipt = replay(args.cli.resolve(), args.upstream.resolve(), Path(tmp))
    output = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(output)
    else:
        print(output, end="")


if __name__ == "__main__":
    main()
