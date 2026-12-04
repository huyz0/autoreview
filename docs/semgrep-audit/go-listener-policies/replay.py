"""Replay the pinned Go listener rules and scoped application controls."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
BIND = "go-listener-wildcard-bind"
HTTP = "go-http-listener-requires-tls"
GRPC = "go-grpc-listener-requires-tls"
SPECS = {
    BIND: ("go/lang/security/audit/net/bind_all", "avoid-bind-to-all-interfaces", [".go"]),
    HTTP: ("go/lang/security/audit/net/use-tls", "use-tls", [".go", ".fixed.go"]),
    GRPC: ("go/grpc/security/grpc-server-insecure-connection", "grpc-server-insecure-connection", [".go"]),
}
EXPECT_RAW = [(BIND, "pinned/bind_all.go", 10), (BIND, "pinned/bind_all.go", 19),
              (HTTP, "pinned/use-tls.go", 16)]
GLOBS = "['pinned/*.go', 'service/*.go']"
HERE = Path(__file__).resolve().parent


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        capture_output=True, check=True,
    ).stdout


def commit(repo, name):
    git(repo, "add", "-A")
    git(repo, "commit", "--allow-empty", "-qm", name)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def digest(content):
    return hashlib.sha256(content).hexdigest()


def pinned_files(repo, upstream):
    evidence = []
    for native, (stem, rule, suffixes) in SPECS.items():
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        assert re.search(rf"^\s*- id: {re.escape(rule)}\s*$", definition.decode(), re.MULTILINE)
        for suffix in suffixes:
            source = git(upstream, "show", f"{PIN}:{stem}{suffix}")
            path = f"pinned/{Path(stem).name}{suffix}"
            (repo / path).write_bytes(source)
            markers = {"ruleid": [], "ok": []}
            for line, value in enumerate(source.decode().splitlines(), 1):
                match = re.fullmatch(rf"\s*//\s*(ruleid|ok):\s*{re.escape(rule)}\s*", value)
                if match:
                    markers[match[1]].append(line + 1)
            evidence.append({"native": native, "upstream_rule": rule, "path": path,
                             "definition": f"{stem}.yaml", "definition_sha256": digest(definition),
                             "source_sha256": digest(source), "markers": markers})
    return evidence


def observe(cli, repo, report, base, head):
    report.unlink(missing_ok=True)
    result = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=repo, capture_output=True,
    )
    assert report.is_file(), result.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    coverage = data.get("analysisCoverage", [])
    assert result.returncode == 0 or (result.returncode == 1 and coverage), result.stderr.decode()
    assert not any(issue.get("rule") in SPECS for issue in coverage), coverage
    findings = []
    related = []
    for item in data["findings"]:
        rule = item["source"].get("ruleId")
        if rule not in SPECS:
            continue
        site = item["location"]
        findings.append((rule, site["path"], site["range"]["startLine"]))
        if rule == GRPC:
            related.extend((loc["path"], loc["range"]["startLine"])
                           for loc in item.get("relatedLocations", []))
    return sorted(findings), sorted(related)


def replay(cli, upstream, tmp):
    repo = tmp / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    base = commit(repo, "Empty fixture baseline")
    for folder in ("pinned", "service", "outside", ".autoreview"):
        (repo / folder).mkdir()
    evidence = pinned_files(repo, upstream)
    controls = (HERE / "controls.go").read_bytes()
    expected = EXPECT_RAW + [
        (rule, "service/controls.go", line)
        for line, value in enumerate(controls.decode().splitlines(), 1)
        for rule in SPECS
        if value.endswith(f"// finding: {rule}")
    ]
    for folder in ("service", "outside"):
        (repo / folder / "controls.go").write_bytes(controls)
    runs = {}
    for state, rule_ids in {"off": (), "bind": (BIND,), "tls": (HTTP, GRPC), "both": tuple(SPECS)}.items():
        if rule_ids:
            policy = ["artifactChecks:"]
            if BIND in rule_ids:
                policy.append(f"  goExplicitListenerBindPaths: {GLOBS}")
            if HTTP in rule_ids:
                policy.append(f"  goListenerTlsPaths: {GLOBS}")
            (repo / ".autoreview/config.yaml").write_text("\n".join(policy) + "\n")
        head = commit(repo, f"Listener policy {state}")
        actual, related = observe(cli, repo, tmp / "report.json", base, head)
        wanted = sorted(item for item in expected if item[0] in rule_ids)
        assert actual == wanted, {"state": state, "actual": actual, "expected": wanted}
        expected_related = [("service/controls.go", 47), ("service/controls.go", 52)] if GRPC in rule_ids else []
        assert related == expected_related, {"state": state, "related": related}
        runs[state] = {"findings": actual, "grpc_related": related}
    return {"upstream_pin": PIN, "cli_sha256": digest(cli.read_bytes()), "fixtures": evidence,
            "controls_sha256": digest(controls), "runs": runs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="go-listener-replay-") as temp:
        evidence = replay(args.cli.resolve(), args.upstream.resolve(), Path(temp))
    content = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(content)
    else:
        print(content, end="")


if __name__ == "__main__":
    main()
