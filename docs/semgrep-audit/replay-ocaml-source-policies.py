"""Replay OCaml security and equality scopes on pinned source and independent controls."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
SECURITY = "ocaml-standard-library-input-security-policy"
EQUALITY = "ocaml-structural-equality-required"
PINNED = {
    "best-practice/exception": {"bad-reraise": [5, 13, 25]},
    "security/digest": {"ocamllint-digest": [2]},
    "security/marshal": {"ocamllint-marshal": [2]},
    "security/filenameconcat": {"ocamllint-filenameconcat": [2]},
    "security/exec": {"ocamllint-exec": [4, 6, 8, 10, 12]},
    "correctness/physical-vs-structural": {"physical-not-equal": [3], "physical-equal": [9]},
}
CHECKS = {
    "strongDigests": {"pinned/security/fixture_digest.ml": [2], "controls/security.ml": [1]},
    "noMarshalInput": {"pinned/security/fixture_marshal.ml": [2], "controls/security.ml": [2]},
    "containedPathSuffixes": {"pinned/security/fixture_filenameconcat.ml": [2]},
    "literalShellCommands": {"pinned/security/fixture_exec.ml": [10, 12], "controls/security.ml": [3]},
}
PHYSICAL = {"pinned/correctness/fixture_physical_vs_structural.ml": [3, 9]}
CONTROLS = {
    "controls/security.ml": """let hash source = Stdlib.Digest.bytes source
let decode data = Stdlib.Marshal.from_bytes data 0
let run command = Unix.system command
let fixed () = Sys.command "printf '%s\\n' ready"
let quoted () = Sys.command {|printf '%s\\n' ready|}
let launch executable arguments env = Unix.execve executable arguments env
let contained root part = Filename.concat root part
let file root = Filename.concat root "reports/result.json"
let normalized root = Filename.concat root "old/../current"
let same_value left right = left = right
let different_value left right = left <> right
""",
    "controls/rebound.ml": """module Digest = struct let string bytes = bytes end
let ( == ) left right = left = right
let compare left right = left == right
let preserve value = Digest.string value
""",
    "outside/equality.ml": "let same_identity left right = left == right\n",
    "outside/checksum.ml": "let legacy_checksum value = Digest.string value\n",
}


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def write(repo, name, contents):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(contents)


def commit(repo, title):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", title)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def stage(repo, upstream):
    evidence = []
    for path, markers in PINNED.items():
        fixture = f"ocaml/lang/{path}.ml"
        raw = git(upstream, "show", f"{PIN}:{fixture}")
        source = raw.decode().splitlines()
        for rule, expected in markers.items():
            marker = re.compile(rf"\(\* ruleid:{re.escape(rule)} \*\)")
            observed = [i + 2 for i, line in enumerate(source) if marker.search(line)]
            assert expected == observed, (fixture, rule, expected, observed)
        # The staged module name must not shadow an OCaml standard module named in the fixture.
        category, fixture_name = path.split("/")
        staged = f"pinned/{category}/fixture_{fixture_name.replace('-', '_')}.ml"
        write(repo, staged, raw)
        evidence.append({
            "upstream_path": f"ocaml/lang/{path}.yaml", "pinned_fixture": fixture, "staged": staged,
            "pinned_positive_lines": markers, "sha256": sha256(raw).hexdigest(),
        })
    for name, source in CONTROLS.items():
        write(repo, name, source.encode())
    return evidence


def cases():
    security_paths = ["pinned/security/*.ml", "controls/*.ml"]
    equality_paths = ["pinned/correctness/*.ml", "controls/*.ml"]
    yield "policy off", {}, {}
    for check, hits in CHECKS.items():
        yield check, {"ocamlInputSecurity": [{"paths": security_paths, "checks": [check]}]}, {
            SECURITY: hits,
        }
    yield "structural equality", {"ocamlStructuralEquality": equality_paths}, {EQUALITY: PHYSICAL}
    yield "nonmatching scopes", {
        "ocamlInputSecurity": [{"paths": ["lib/*.ml"], "checks": list(CHECKS)}],
        "ocamlStructuralEquality": ["lib/*.ml"],
    }, {}
    combined = {}
    for hits in CHECKS.values():
        for path, lines in hits.items():
            combined.setdefault(path, []).extend(lines)
    yield "combined", {
        "ocamlInputSecurity": [{"paths": security_paths, "checks": list(CHECKS)}],
        "ocamlStructuralEquality": equality_paths,
    }, {SECURITY: combined, EQUALITY: PHYSICAL}


def replay(cli, repo, directory, base, label, settings):
    write(repo, ".autoreview/config.yaml", json.dumps({"artifactChecks": settings}).encode())
    head = commit(repo, label)
    report_path = directory / "report.json"
    report_path.unlink(missing_ok=True)
    result = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--aspects", "security,correctness", "--static-only", "--report-json", report_path],
        cwd=repo, capture_output=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=f"{SECURITY},{EQUALITY}",
                 XDG_CACHE_HOME=str(directory / "cache")),
    )
    assert report_path.is_file(), result.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"]["head"] == head
    assert result.returncode == 0 and not report.get("analysisCoverage"), (
        result.returncode, report.get("analysisCoverage"), result.stderr.decode(),
    )
    hits = {}
    for finding in report["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in (SECURITY, EQUALITY):
            location = finding["location"]
            hits.setdefault(rule, {}).setdefault(location["path"], []).append(
                location["range"]["startLine"]
            )
    for hits_by_path in hits.values():
        for lines in hits_by_path.values():
            lines.sort()
    return {"case": label, "fixture_commit": head, "settings": settings, "exact_native_hits": hits}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("detector_commit")
    parser.add_argument("--baseline", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-ocaml-source-policy-") as tmp:
        directory = Path(tmp)
        repo = directory / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        evidence = stage(repo, args.upstream)
        observed = []
        for label, settings, expected in cases():
            if args.baseline and settings:
                continue
            sample = replay(args.cli, repo, directory, base, label, settings)
            assert sample["exact_native_hits"] == expected, (sample, expected)
            observed.append(sample)
    with args.cli.open("rb") as executable:
        cli_hash = file_digest(executable, "sha256").hexdigest()
    print(json.dumps({
        "semgrep_pin": PIN, "detector_commit": args.detector_commit, "cli_sha256": cli_hash,
        "mappings": evidence, "controls": list(CONTROLS), "cases": observed,
    }, indent=2))


if __name__ == "__main__":
    main()
