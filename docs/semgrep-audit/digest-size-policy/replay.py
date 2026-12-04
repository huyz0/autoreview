"""Replay the five pinned 224-bit digest policy mappings through the native CLI."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "crypto-224-bit-digest-disallowed"
FIXTURES = {
    "go/lang/security/audit/crypto/sha224-hash.go": (22, 27, 37, 42),
    "java/lang/security/audit/crypto/use-of-sha224.java": (8, 16, 22, 53),
    "php/lang/security/audit/sha224-hash.php": (4, 7, 10),
    "python/lang/security/audit/sha224-hash.py": (4, 7),
    "ruby/lang/security/audit/sha224-hash.rb": (5, 7, 9, 11),
}
CONTROLS = {
    "digest.go": (
        'package demo\nimport algorithms "crypto/sha256"\n'
        'func short(data []byte) { _ = algorithms.Sum224(data) }\n'
        'func regular(data []byte) { _ = algorithms.Sum256(data) }\n'
        'func local(algorithms Client) { _ = algorithms.New224() }\n',
        (3,),
    ),
    "DigestPolicy.java": (
        'import java.security.MessageDigest;\n'
        'class DigestPolicy {\n'
        ' void shortDigest() throws Exception { MessageDigest.getInstance("SHA-512/224"); }\n'
        ' void regular() throws Exception { MessageDigest.getInstance("SHA-512"); }\n'
        ' void local(Client MessageDigest) { MessageDigest.getInstance("SHA-224"); }\n'
        '}\n',
        (3,),
    ),
    "digest.php": (
        '<?php\n\\hash("sha3-224", $message);\n'
        'hash_hmac("sha512/224", $message, $secret);\n'
        'hash("sha256", $message);\n'
        'hash_hmac("sha224", $message);\n'
        '$service->hash("sha224", $message);\n',
        (2, 3),
    ),
    "digest.py": (
        'from hashlib import sha224 as short_hash, sha256\n'
        'short_hash(message)\n'
        'short_hash(message, usedforsecurity=False)\n'
        'sha256(message)\n'
        'def local(short_hash):\n    return short_hash(message)\n',
        (2,),
    ),
    "digest.rb": (
        'require "openssl"\n'
        'OpenSSL::Digest.new("SHA3-224")\n'
        'OpenSSL::HMAC.digest("SHA224", key, message)\n'
        'OpenSSL::HMAC.digest("SHA256", key, message)\n',
        (2, 3),
    ),
    "shadow.rb": (
        'require "openssl"\nmodule OpenSSL; end\n'
        'OpenSSL::Digest.new("SHA224")\n',
        (),
    ),
}


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        capture_output=True, check=True,
    ).stdout


def commit(repo, label):
    git(repo, "add", "-A")
    git(repo, "commit", "--allow-empty", "-qm", label)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inspect(cli, repo, report, base, head):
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
    assert not any(issue.get("rule") == RULE for issue in coverage), coverage
    findings = [finding["location"] for finding in data["findings"] if finding["source"].get("ruleId") == RULE]
    assert all(finding["snippet"] == "Digest API selects a 224-bit output" for finding in findings), findings
    return sorted((location["path"], location["range"]["startLine"]) for location in findings)


def replay(cli, upstream, workspace):
    repo = workspace / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    base = commit(repo, "Empty fixture baseline")
    for folder in ("pinned", "protocol", "outside", ".autoreview"):
        (repo / folder).mkdir()
    evidence, expected = [], []
    for upstream_path, lines in FIXTURES.items():
        fixture = Path(upstream_path)
        definition = fixture.with_suffix(".yaml")
        path = f"pinned/{fixture.name}"
        rule = fixture.stem
        source = git(upstream, "show", f"{PIN}:{upstream_path}")
        yaml = git(upstream, "show", f"{PIN}:{definition}")
        markers = {"ruleid": [], "ok": []}
        for line, value in enumerate(source.decode().splitlines(), 1):
            match = re.fullmatch(rf"\s*(?://|#)\s*(ruleid|ok):\s*{rule}\s*", value)
            if match:
                markers[match[1]].append(line + 1)
        (repo / path).write_bytes(source)
        expected.extend((path, line) for line in lines)
        evidence.append({"path": upstream_path, "fixture_sha256": sha(source),
                         "definition_sha256": sha(yaml), "markers": markers})
    for name, (source, lines) in CONTROLS.items():
        for folder in ("protocol", "outside"):
            (repo / folder / name).write_text(source)
        expected.extend((f"protocol/{name}", line) for line in lines)
    report = workspace / "report.json"
    off = inspect(cli, repo, report, base, commit(repo, "Policy absent"))
    assert off == [], off
    (repo / ".autoreview/config.yaml").write_text(
        "artifactChecks:\n  digestMinimum256Paths: ['pinned/*', 'protocol/*']\n",
    )
    on = inspect(cli, repo, report, base, commit(repo, "Scope the 256-bit digest policy"))
    assert on == sorted(expected), {"wanted": sorted(expected), "actual": on}
    return {"upstream_pin": PIN, "rule_id": RULE, "cli_sha256": sha(cli.read_bytes()),
            "fixtures": evidence, "controls_sha256": {n: sha(s.encode()) for n, (s, _) in CONTROLS.items()},
            "findings": {"policy_off": off, "policy_on": on}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="digest-size-replay-") as temp:
        evidence = replay(args.cli.resolve(), args.upstream.resolve(), Path(temp))
    content = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(content)
    else:
        print(content, end="")


if __name__ == "__main__":
    main()
