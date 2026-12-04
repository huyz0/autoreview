"""Replay pinned Spring Boot Actuator definitions against an exact archived CLI."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import CONTROLS, MODERN, PROPERTIES, maven_manifest


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CHECKPOINT = "bde00596c9f62cf586b4adb3b0cfe13f5bea23df"
CLI_SHA256 = "6f5e81def4a005e131eea24b1d9273b5b60fcdcd9b92ff7a4f01afdcfd5032e0"
NATIVE = "spring-actuator-sensitive-web-exposure"
UPSTREAM = "java/spring/security/audit"
PINS = (
    ("spring-actuator-fully-enabled", "spring-actuator-fully-enabled", ".properties"),
    ("spring-actuator-fully-enabled-yaml", "spring-actuator-fully-enabled-yaml", ".test.yaml"),
    ("spring-actuator-dangerous-endpoints-enabled", "spring-actuator-non-health-enabled", ".properties"),
    ("spring-actuator-dangerous-endpoints-enabled-yaml", "spring-actuator-non-health-enabled-yaml", ".test.yaml"),
)


def digest(source):
    if isinstance(source, str):
        source = source.encode()
    return hashlib.sha256(source).hexdigest()


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        env=dict(os.environ, GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
                 GIT_COMMITTER_DATE="2026-01-01T00:00:00Z"),
        check=True, capture_output=True, timeout=15,
    ).stdout


def put(repo, relative, source):
    path = repo / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(source.encode() if isinstance(source, str) else source)


def repo_at(output, label):
    repo = output / label
    repo.mkdir()
    git(repo, "init", "-q")
    return repo


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def replay(cli, repo, output, base, label):
    head = commit(repo, label)
    report_file = output / "report.json"
    report_file.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report_file],
        cwd=repo,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=NATIVE,
                 XDG_CACHE_HOME=str(output / "cache")),
        capture_output=True, timeout=50,
    )
    assert report_file.is_file(), run.stderr.decode(errors="replace")
    report = json.loads(report_file.read_bytes())
    assert report["target"]["commits"] == {"head": head, "base": base}, report["target"]
    coverage = report.get("analysisCoverage", [])
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode())
    hits, other_ids = [], Counter()
    for finding in report["findings"]:
        rule = finding["source"].get("ruleId", "unknown")
        if rule != NATIVE:
            other_ids[rule] += 1
            continue
        at = finding["location"]
        hits.append({
            "path": at["path"],
            "range": at["range"],
            "message": finding["message"],
            "related": [{
                "path": loc["path"],
                "range": loc["range"],
            } for loc in finding.get("relatedLocations", []) or []],
        })
    hits.sort(key=lambda hit: (hit["path"], hit["range"]["startLine"], hit["message"]))
    return {"base": base, "head": head, "native": NATIVE, "hits": hits,
            "other_finding_counts": other_ids, "analysis_coverage": coverage}


def markers(source, rule, annotation):
    marker = re.compile(rf"#\s*{annotation}:\s*{re.escape(rule)}\s*$")
    return [index + 1 for index, line in enumerate(source.decode().splitlines(), 1)
            if marker.search(line)]


def pin_replays(cli, upstream, output):
    raw = repo_at(output, "raw")
    bound = repo_at(output, "bound")
    single = repo_at(output, "split")
    evidence = {}
    for rule, stem, suffix in PINS:
        fixture = f"{UPSTREAM}/{stem}{suffix}"
        definition = f"{UPSTREAM}/{stem}.yaml"
        source = git(upstream, "show", f"{PIN}:{fixture}")
        spec = git(upstream, "show", f"{PIN}:{definition}")
        assert re.search(rb"\bid:\s*" + rule.encode() + rb"[ \t]*$", spec, re.MULTILINE), rule
        raw_path = f"upstream/{stem}{suffix}"
        extension = ".yaml" if suffix.endswith(".yaml") else ".properties"
        bound_path = f"pins/{stem}/src/main/resources/application{extension}"
        put(bound, f"pins/{stem}/pom.xml", maven_manifest(stem, MODERN))
        row = {
            "upstream_definition": definition, "upstream_fixture": fixture,
            "definition_sha256": digest(spec), "fixture_sha256": digest(source),
            "positive_lines": markers(source, rule, "ruleid"),
            "clean_lines": markers(source, rule, "ok"),
            "raw_replay_path": raw_path, "conventional_replay_path": bound_path,
        }
        assert row["positive_lines"], rule
        if rule == "spring-actuator-dangerous-endpoints-enabled":
            split_path = PROPERTIES
            split_source = b"".join(source.splitlines(keepends=True)[:row["positive_lines"][0]])
            row.update(split_replay_path=split_path, split_sha256=digest(split_source))
            put(single, "pom.xml", maven_manifest(stem, MODERN))
        evidence[rule] = source, row
    base_raw = commit(raw, "Empty raw pin fixture")
    base_bound = commit(bound, "Spring Boot project metadata for conventional copies")
    base_single = commit(single, "Spring Boot project metadata for split pin")
    for source, row in evidence.values():
        put(raw, row["raw_replay_path"], source)
        put(bound, row["conventional_replay_path"], source)
        if "split_replay_path" in row:
            put(single, row["split_replay_path"],
                b"".join(source.splitlines(keepends=True)[:row["positive_lines"][0]]))
    runs = {
        "unmodified_pin_names": replay(cli, raw, output, base_raw, "Unmodified pinned bytes and names"),
        "conventional_pin_paths": replay(cli, bound, output, base_bound, "Pinned bytes at conventional Spring paths"),
        "split_named_endpoint_positive": replay(cli, single, output, base_single, "Isolate the named endpoints before later assignments"),
    }
    return {rule: row for rule, (_, row) in evidence.items()}, runs


def authored_replay(cli, output):
    repo = repo_at(output, "authored")
    proofs = {}
    for name, control in CONTROLS.items():
        manifest = maven_manifest(name, control.version)
        put(repo, f"{name}/pom.xml", manifest)
        for path, source in control.base_files:
            put(repo, f"{name}/{path}", source)
        proofs[name] = {
            "changed_path": f"{name}/{control.path}",
            "changed_sha256": digest(control.source),
            "boot_parent_version": control.version,
            "boot_manifest_sha256": digest(manifest),
            "unchanged_sources": {
                f"{name}/{path}": digest(source) for path, source in control.base_files
            },
            "framework_contract": control.expected,
        }
    base = commit(repo, "Declare independent Spring version and unchanged control inputs")
    for name, control in CONTROLS.items():
        put(repo, f"{name}/{control.path}", control.source)
    return proofs, replay(cli, repo, output, base, "Authored Actuator declarations")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--candidate", metavar="COMMIT")
    args = parser.parse_args()
    if args.candidate and not args.compare:
        parser.error("--candidate requires the exact baseline receipt via --compare")
    with args.cli.open("rb") as stream:
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
    if not args.candidate:
        assert checksum == CLI_SHA256, checksum
    with tempfile.TemporaryDirectory(prefix="autoreview-spring-actuator-") as directory:
        output = Path(directory)
        pins, runs = pin_replays(args.cli, args.upstream, output)
        controls, runs["authored_version_and_ownership_controls"] = authored_replay(args.cli, output)
    result = {"semgrep_pin": PIN, "detector_commit": args.candidate or CHECKPOINT,
              "cli_sha256": checksum,
              "exact_fixture_rule_ids": [NATIVE], "pins": pins,
              "controls": controls, "runs": runs}
    if args.compare:
        baseline = json.loads(args.compare.read_bytes())
        if args.candidate:
            verify_candidate(pins, controls, runs, baseline)
        else:
            assert result == baseline, "Replay diverged from exact receipt"
    print(json.dumps(result, indent=2, sort_keys=True))


def verify_candidate(pins, controls, runs, baseline):
    assert pins == baseline["pins"] and controls == baseline["controls"]
    additions = {
        "modern-endpoint-over-legacy-default": 4,
        "legacy-endpoint-over-modern-default": 2,
        "legacy-endpoint-over-modern-read-only-default": 2,
        "modern-default-opt-in-shutdown": 2,
        "legacy-default-opt-in-shutdown": 2,
        "multi-document-yaml-opt-in": 2,
    }
    removed = {
        "same-scope-alternative-defaults",
        "same-scope-alternative-endpoint",
        "boot-three-five-heapdump-default",
        "boot-four-heapdump-default",
        "multi-document-yaml-exclude",
        "multi-document-properties-cap",
    }
    for name, report in runs.items():
        assert not report["analysis_coverage"], (name, report["analysis_coverage"])
        expected = {(hit["path"], hit["range"]["startLine"]) for hit in baseline["runs"][name]["hits"]}
        if name == "authored_version_and_ownership_controls":
            expected = {hit for hit in expected if hit[0].split("/", 1)[0] not in removed}
            expected.update((controls[module]["changed_path"], line) for module, line in additions.items())
        actual = {(hit["path"], hit["range"]["startLine"]) for hit in report["hits"]}
        assert actual == expected, (name, sorted(actual - expected), sorted(expected - actual))


if __name__ == "__main__":
    main()
