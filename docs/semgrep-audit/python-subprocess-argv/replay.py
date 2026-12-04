"""Static replay for a POSIX subprocess argv collapsed into a program name."""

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
FIXTURE_BASE = "8df5834b91991efa198ef2e75686dbff2e63fc1e"
ARCHIVE = "50f9793d0d629b342869e298e402bf75359d7376"
ARCHIVE_SHA256 = "228f63ee692e21ae5636249c6a501c9420f1f215c83035d6382c48e7a5e8a328"
STEM = "python/lang/security/audit/subprocess-list-passed-as-string"
PIN_ID = "subprocess-list-passed-as-string"
CALIBRATION = "python-subprocess-call-status-discarded"
PROPOSED = "python-subprocess-posix-argv-collapsed-to-string"
CONTROLS = {
    "controls/process_args.py": """import os
import subprocess as process
import sys
from subprocess import Popen as launch, check_output as capture

def flattened_inline():
    if os.name == "posix" and sys.executable:
        return process.run(" ".join([sys.executable, "--version"]), check=True)

def flattened_local():
    if os.name == "posix" and sys.executable:
        args = (sys.executable, "--version")
        command = " ".join(args)
        return capture(command, text=True, shell=False)

def flattened_popen():
    if os.name == "posix" and sys.executable:
        child = launch(args=" ".join((sys.executable, "--version")), shell=False)
        return child.wait()

def vector_inline():
    if os.name == "posix" and sys.executable:
        return process.run([sys.executable, "--version"], check=True)

def vector_local():
    if os.name == "posix" and sys.executable:
        args = (sys.executable, "--version")
        return capture(args, text=True)

def executable_without_arguments():
    if os.name == "posix" and sys.executable:
        return process.run(sys.executable, input="", text=True, check=True)

def joined_executable_without_arguments():
    if os.name == "posix" and sys.executable:
        return process.run(" ".join([sys.executable]), input="", text=True, check=True)

def windows_command_line():
    if os.name == "nt" and sys.executable:
        return process.run(" ".join([sys.executable, "--version"]), check=True)

def portable_without_platform_refinement():
    if sys.executable:
        return process.run(" ".join([sys.executable, "--version"]), check=True)

def platform_test_can_match_non_posix():
    if (os.name == "posix" or os.name == "nt") and sys.executable:
        return process.run(" ".join([sys.executable, "--version"]), check=True)

def unknown_shell(use_shell):
    if os.name == "posix" and sys.executable:
        return process.run(" ".join([sys.executable, "--version"]), shell=use_shell)

def executable_override(program):
    if os.name == "posix" and sys.executable:
        return process.run(" ".join([sys.executable, "--version"]), executable=program)

def explicit_shell_command():
    if os.name == "posix":
        return process.run("printf version", shell=True, check=True)

def unknown_vector(args):
    if os.name == "posix":
        return process.run(" ".join(args), shell=False, check=True)

def escaped_vector(prepare):
    if os.name == "posix" and sys.executable:
        args = [sys.executable, "--version"]
        prepare(args)
        return process.run(" ".join(args), check=True)

def reassigned_process(process):
    if os.name == "posix" and sys.executable:
        return process.run(" ".join([sys.executable, "--version"]), check=True)
""",
    "controls/status.py": """import subprocess as process
import sys

def discard():
    process.call([sys.executable, "--version"])

def check():
    status = process.call([sys.executable, "--version"])
    return status == 0
""",
    "shadow/subprocess.py": """def run(text, **options):
    return text
""",
    "shadow/tool.py": """import os
import subprocess
import sys

def local_renderer():
    if os.name == "posix" and sys.executable:
        return subprocess.run(" ".join([sys.executable, "--version"]), check=True)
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
    definition = git(upstream, env, "show", f"{PIN}:{STEM}.yaml")
    source = git(upstream, env, "show", f"{PIN}:{STEM}.py")
    assert re.search(rb"^\s*- id: " + PIN_ID.encode() + rb"\s*$", definition, re.M)
    files = {path: text.encode() for path, text in CONTROLS.items()}
    files["pins/subprocess-list-passed-as-string.py"] = source
    for path, value in files.items():
        put(repo, path, value)
    markers = {"ruleid": [], "ok": []}
    for line, text in enumerate(source.decode().splitlines(), 1):
        if match := re.fullmatch(rf"\s*#\s*(ruleid|ok):\s*{PIN_ID}\s*", text):
            markers[match[1]].append(line + 1)
    evidence = {"definition": f"{STEM}.yaml", "source": f"{STEM}.py",
                "definition_sha256": sha256(definition).hexdigest(),
                "rule_id": PIN_ID, "markers": markers}
    return evidence, {path: sha256(files[path]).hexdigest() for path in sorted(files)}


def check_catalog(cli, repo, env, candidate):
    catalog = json.loads(subprocess.check_output([cli, "rules", "list", "--json"],
                                                cwd=repo, env=env, timeout=15))
    native_ids = {entry["id"] for entry in catalog if entry["kind"] == "framework"}
    assert CALIBRATION in native_ids and (PROPOSED in native_ids) == candidate
    return sorted(rule for rule in native_ids if rule.startswith("python-")
                  and any(term in rule for term in ("subprocess", "executable", "argv")))


def observe(cli, repo, report, env, base, head, candidate):
    selected = {CALIBRATION, PROPOSED} if candidate else {CALIBRATION}
    process = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
         "--report-json", report],
        cwd=repo, env=dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(selected)),
                           XDG_CACHE_HOME=str(report.parent / "cache")),
        capture_output=True, timeout=40,
    )
    assert report.is_file(), process.stderr.decode()
    result = json.loads(report.read_bytes())
    assert result["target"]["commits"] == {"base": base, "head": head}
    coverage = result.get("analysisCoverage", [])
    assert process.returncode == 0 and not coverage, (coverage, process.stderr.decode())
    hits = []
    for finding in result["findings"]:
        rule = finding["source"].get("ruleId")
        if rule not in selected:
            continue
        primary = finding["location"]
        related = sorted([loc["path"], loc["range"]["startLine"]]
                         for loc in finding.get("relatedLocations") or [])
        hits.append([rule, primary["path"], primary["range"]["startLine"], related])
    return sorted(hits), coverage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda name: Path(name).resolve(strict=True))
    parser.add_argument("upstream", type=lambda name: Path(name).resolve(strict=True))
    parser.add_argument("--expected", type=Path)
    parser.add_argument("--candidate-commit")
    parser.add_argument("--candidate-sha")
    args = parser.parse_args()
    with args.cli.open("rb") as file:
        checksum = file_digest(file, "sha256").hexdigest()
    assert checksum == (args.candidate_sha or ARCHIVE_SHA256), checksum
    if args.candidate_sha:
        assert re.fullmatch(r"[0-9a-f]{40}", args.candidate_commit or "")
    candidate = args.candidate_sha is not None
    env = dict(os.environ, GIT_CONFIG_COUNT="2",
               GIT_CONFIG_KEY_0="maintenance.auto", GIT_CONFIG_VALUE_0="false",
               GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    with tempfile.TemporaryDirectory(prefix="autoreview-python-subprocess-argv-") as folder:
        stage_dir = Path(folder)
        repo = stage_dir / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", b"Static Python subprocess API verification\n")
        base = commit(repo, env, "Prepare subprocess argument baseline")
        upstream, hashes = stage(repo, env, args.upstream)
        head = commit(repo, env, "Stage pinned and authored subprocess argument cases")
        catalog = check_catalog(args.cli, repo, env, candidate)
        hits, coverage = observe(args.cli, repo, stage_dir / "report.json", env, base, head, candidate)
    receipt = {"archive_commit": ARCHIVE, "archive_sha256": checksum, "fixture_base": FIXTURE_BASE,
               "semgrep_pin": PIN, "upstream": upstream, "source_sha256": hashes,
               "catalog_related_native_ids": catalog, "exact_findings": hits,
               "analysis_coverage": coverage}
    if args.expected or candidate:
        expected_path = args.expected or Path(__file__).with_name("baseline.json")
        expected = json.loads(expected_path.read_bytes())
        if candidate:
            path = "controls/process_args.py"
            receipt["candidate_commit"] = args.candidate_commit
            expected["candidate_commit"] = args.candidate_commit
            expected["archive_sha256"] = checksum
            expected["catalog_related_native_ids"] = sorted(
                expected["catalog_related_native_ids"] + [PROPOSED]
            )
            expected["exact_findings"] = sorted(expected["exact_findings"] + [
                [PROPOSED, path, 8, [[path, 7]]],
                [PROPOSED, path, 14, [[path, 11], [path, 12]]],
                [PROPOSED, path, 18, [[path, 17]]],
            ])
        assert receipt == expected, {"expected": expected, "actual": receipt}
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
