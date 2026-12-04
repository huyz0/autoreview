"""Replay Python Telnet and HTTP pool rules with separate clean controls."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "python-cleartext-client-url"
SPECS = {
    "python/lang/security/audit/telnetlib": ("telnetlib", "pinned-telnet.py", ()),
    "python/lang/security/audit/network/http-not-https-connection": (
        "http-not-https-connection", "pinned-http-pool.py", (4,)
    ),
}
CONTROLS = {
    "clients.py": '''
from telnetlib import Telnet as connect
from urllib3 import connectionpool as pools
HOST = "terminal.example.invalid"
connect(HOST)  # finding
client = connect()
client.open(host="terminal.example.invalid")  # finding
connect("2001:db8::1", timeout=3)  # finding
connect("127.0.0.1")
connect("::1")
connect("::ffff:127.0.0.1")
connect("workstation.localhost.")
connect("")
connect("http://terminal.example.invalid")
connect(host="terminal.example.invalid", invalid=True)
connect(host="terminal.example.invalid", **options)
connect("terminal.example.invalid", host="localhost")
def local(connect):
    return connect("terminal.example.invalid")
def unresolved(host):
    return connect(host)
pools.HTTPConnectionPool(host="pool.example.invalid")  # finding
pools.HTTPConnectionPool(host="localhost")
pools.HTTPSConnectionPool(host="pool.example.invalid")
'''.lstrip(),
    "local/telnetlib.py": 'def Telnet(host):\n    return host\n',
    "local/client.py": 'from telnetlib import Telnet\nTelnet("terminal.example.invalid")\n',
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


def replay(cli, upstream, directory):
    repo = directory / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    base = commit(repo, "Empty Python transport fixture baseline")
    fixtures = []
    wanted = []
    for stem, (rule, destination, expected) in SPECS.items():
        source = git(upstream, "show", f"{PIN}:{stem}.py")
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        assert re.search(rf"^\s*- id: {rule}\s*$", definition.decode(), re.MULTILINE)
        (repo / destination).write_bytes(source)
        markers = {"ok": [], "ruleid": []}
        for line, value in enumerate(source.decode().splitlines(), 1):
            matched = re.fullmatch(rf"\s*#\s*(ruleid|ok):\s*{rule}\s*", value)
            if matched:
                markers[matched[1]].append(line + 1)
        fixtures.append({
            "source": f"{stem}.py", "destination": destination, "markers": markers,
            "fixture_sha256": digest(source), "definition_sha256": digest(definition),
        })
        wanted.extend((destination, line) for line in expected)
    for name, source in CONTROLS.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
        wanted.extend((name, line) for line, value in enumerate(source.splitlines(), 1)
                      if value.endswith("# finding"))
    head = commit(repo, "Load pinned Python transport sources and controls")
    report = directory / "report.json"
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report], cwd=repo, capture_output=True,
    )
    assert report.exists(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    coverage = data.get("analysisCoverage", [])
    assert data["target"]["commits"]["head"] == head
    assert run.returncode == 0 or (run.returncode == 1 and coverage), run.stderr.decode()
    assert not any(issue.get("rule") == RULE for issue in coverage), coverage
    findings = []
    for finding in data["findings"]:
        if finding["source"].get("ruleId") != RULE:
            continue
        site = finding["location"]
        assert "example.invalid" not in json.dumps(finding), finding
        findings.append((site["path"], site["range"]["startLine"]))
    assert sorted(findings) == sorted(wanted), {"wanted": sorted(wanted), "actual": sorted(findings)}
    return {"upstream_pin": PIN, "cli_sha256": digest(cli.read_bytes()), "rule_id": RULE,
            "fixtures": fixtures, "findings": sorted(findings),
            "controls_sha256": {name: digest(source.encode()) for name, source in CONTROLS.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="python-transport-replay-") as temp:
        result = replay(args.cli.resolve(), args.upstream.resolve(), Path(temp))
    output = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(output)
    else:
        print(output, end="")


if __name__ == "__main__":
    main()
