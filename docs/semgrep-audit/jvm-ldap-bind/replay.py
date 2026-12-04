"""Replay Java and Kotlin LDAP bind definitions using static source review."""

import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.parent / "express-session-cookie-policy/replay.py"))
git, put, commit, safe_environment = (
    shared[name] for name in ("git", "put", "commit", "safe_environment")
)
PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ID = "anonymous-ldap-bind"
PINS = {
    "java": "java/lang/security/audit/anonymous-ldap-bind",
    "kt": "kotlin/lang/security/anonymous-ldap-bind",
}
RULES = {
    "anonymous": "java-jndi-anonymous-bind-with-principal",
    "empty": "jndi-ldap-simple-bind-empty-password",
}


def fixtures(repo, upstream, env):
    pins, controls, expected = {}, {}, []
    for extension, stem in PINS.items():
        rule = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
        code = git(upstream, env, "show", f"{PIN}:{stem}.{extension}")
        assert re.search(rb"^\s*(?:- )?id: " + ID.encode() + rb"\s*$", rule, re.M)
        labels = {"ruleid": [], "ok": []}
        for line, statement in enumerate(code.decode().splitlines(), 1):
            if marker := re.fullmatch(rf"\s*//\s*(ruleid|ok):\s*{ID}\s*", statement):
                labels[marker[1]].append(line + 1)
        assert labels["ruleid"], labels
        put(repo, f"pins/{ID}.{extension}", code)
        pins[extension] = {
            "definition_sha256": sha256(rule).hexdigest(),
            "source_sha256": sha256(code).hexdigest(),
            "annotation_targets": labels,
        }

        control = (HERE / f"DirectoryConnection.{extension}").read_bytes()
        path = f"controls/DirectoryConnection.{extension}"
        put(repo, path, control)
        controls[path] = sha256(control).hexdigest()
        markers = {}
        for line, statement in enumerate(control.decode().splitlines(), 1):
            if marker := re.search(r"// (source|finding): (anonymous|empty)$", statement):
                kind, key = marker.groups()
                markers.setdefault(key, {})[kind] = line
        assert set(markers) == set(RULES), markers
        expected.extend(
            (RULES[key], path, marker["finding"], marker["source"])
            for key, marker in markers.items()
        )
    return pins, controls, sorted(expected)


def replay(cli, repo, report, env, base, head, expected):
    env = dict(
        env,
        AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(RULES.values())),
        XDG_CACHE_HOME=str(report.parent / "cache"),
    )
    run = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head,
         "--expected-head", head, "--report-json", report],
        cwd=repo, env=env, capture_output=True, timeout=60,
    )
    assert report.is_file(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    assert run.returncode == 0 and not data.get("analysisCoverage"), (
        data.get("analysisCoverage"), run.stderr.decode()
    )
    assert data["target"]["commits"] == {"base": base, "head": head}
    observed = []
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule not in RULES.values():
            continue
        primary = finding["location"]
        [related] = finding["relatedLocations"]
        assert primary["path"] == related["path"]
        observed.append((
            rule, primary["path"], primary["range"]["startLine"],
            related["range"]["startLine"],
        ))
    assert sorted(observed) == expected, (observed, expected)
    return [
        {"rule": rule, "path": path, "activation_line": line, "configuration_line": origin}
        for rule, path, line, origin in sorted(observed)
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    env = safe_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-jvm-ldap-bind-") as directory:
        stage = Path(directory)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "JNDI LDAP source fixtures for static analysis\n")
        base = commit(repo, env, "Empty fixture baseline")
        pins, controls, expected = fixtures(repo, args.upstream, env)
        head = commit(repo, env, "Stage pinned and independent JVM LDAP fixtures")
        findings = replay(args.cli, repo, stage / "report.json", env, base, head, expected)
    print(json.dumps({
        "semgrep_pin": PIN,
        "cli_sha256": digest,
        "base": base,
        "head": head,
        "pins": pins,
        "controls_sha256": controls,
        "findings": findings,
    }, indent=2))


if __name__ == "__main__":
    main()
