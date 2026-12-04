#!/usr/bin/env python3
"""Compare Dockerfile archive policy on an inert build context with exact static review."""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
SOURCE = "50f9793d0d629b342869e298e402bf75359d7376"
ARCHIVED_BINARY = "228f63ee692e21ae5636249c6a501c9420f1f215c83035d6382c48e7a5e8a328"
UPSTREAM = "prefer-copy-over-add"
REMOTE = "dockerfile-remote-add-without-checksum"
LOCAL = "dockerfile-local-tar-add-policy"
PIN_PATH = "pinned/prefer-copy-over-add.dockerfile"
SELECTED = "app/Dockerfile"
AST_GREP = Path("/workspace/audit-runtime/test-tools/node_modules/@ast-grep/cli-linux-x64-gnu")
SCOPE = {
    SELECTED: "build-context",
    "empty/Dockerfile": "empty-context",
    "commented/Dockerfile": "commented-context",
    "ignored/Dockerfile": "ignored-context",
    "ignored-specific/Dockerfile": "specific-context",
    "ambiguous/Dockerfile": "build-context",
}
EXPECTED = {
    SELECTED: {3: "build-context/content/extensionless", 4: "build-context/content/package.tar"},
    "empty/Dockerfile": {2: "empty-context/content/extensionless"},
    "commented/Dockerfile": {2: "commented-context/content/extensionless"},
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args], timeout=8)


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "-c", "user.name=Fixture Replay", "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-qm", message, "--allow-empty")
    return git(repo, "rev-parse", "HEAD").decode().strip()


def write(repo, name, data):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def ustar_payload():
    # Construct one ordinary file header and payload. No archive reader or extraction runs.
    content = b"Inert fixture content.\n"
    header = tarfile.TarInfo("notice.txt")
    header.size = len(content)
    header.mode = 0o644
    encoded = header.tobuf(format=tarfile.USTAR_FORMAT, encoding="ascii")
    encoded_checksum = int(encoded[148:156].rstrip(b"\x00 "), 8)
    assert encoded[257:265] == b"ustar\x0000"
    assert encoded_checksum == sum(encoded[:148] + b" " * 8 + encoded[156:])
    return encoded + content.ljust(512, b"\x00") + bytes(1024)


def stage_assets(repo):
    payload = ustar_payload()
    text = b"This filename ends in .tar and the bytes are plain text.\n"
    corrupt = b"x" + payload[1:]
    compressed = gzip.compress(payload, mtime=0)
    assert corrupt[148:156] == payload[148:156]
    assert sum(corrupt[:148]) != sum(payload[:148])
    for directory in set(SCOPE.values()) | {"alternate-context", "unselected", "outside"}:
        write(repo, f"{directory}/content/extensionless", payload)
    write(repo, "build-context/content/package.tar", payload)
    write(repo, "build-context/content/text.tar", text)
    write(repo, "build-context/content/bad-checksum.tar", corrupt)
    write(repo, "build-context/content/package.tar.gz", compressed)
    write(repo, "build-context/content/directory/.keep", b"")
    write(repo, "build-context/linked-in-context/extensionless", payload)
    (repo / "build-context/content/symlink.tar").symlink_to("extensionless")
    (repo / "build-context/content/link-dir").symlink_to("../linked-in-context", target_is_directory=True)
    write(repo, "outside/extensionless", payload)
    write(repo, "empty-context/.dockerignore", b"")
    write(repo, "commented-context/.dockerignore", b"# comment candidate\n\n")
    write(repo, "ignored-context/.dockerignore", b"content/extensionless\n")
    write(repo, "ignored-specific/Dockerfile.dockerignore", b"content/extensionless\n")
    return {"ustar": sha(payload), "tar_named_text": sha(text),
            "incorrect_header_checksum": sha(corrupt), "gzip": sha(compressed)}


def stage_dockerfiles(repo, upstream):
    source = f"dockerfile/best-practice/{UPSTREAM}"
    definition = git(upstream, "show", f"{PIN}:{source}.yaml")
    raw = git(upstream, "show", f"{PIN}:{source}.dockerfile")
    positive, clean = (
        [i + 2 for i, line in enumerate(raw.splitlines()) if f"# {marker}: {UPSTREAM}".encode() in line]
        for marker in ("ruleid", "ok")
    )
    assert positive == [4, 7, 10, 13] and clean == [16, 19, 22, 25, 28, 31]
    write(repo, PIN_PATH, raw)
    controls = Path(__file__).with_name("controls")
    write(repo, SELECTED, (controls / "selected.Dockerfile").read_bytes())
    simple = (controls / "single.Dockerfile").read_bytes()
    for dockerfile in set(SCOPE) - {SELECTED} | {"unselected/Dockerfile"}:
        write(repo, dockerfile, simple)
    return {"definition": source + ".yaml", "fixture": source + ".dockerfile",
            "definition_sha256": sha(definition), "fixture_sha256": sha(raw),
            "positive_marker_targets": positive, "clean_marker_targets": clean}


def configuration(repo, enabled):
    owners = [{"paths": [file], "context": context} for file, context in SCOPE.items()]
    owners.append({"paths": ["ambiguous/Dockerfile"], "context": "alternate-context"})
    config = {"artifactChecks": {"dockerfileLocalArchiveAdds": owners} if enabled else {}}
    write(repo, ".autoreview/config.yaml", (json.dumps(config) + "\n").encode())


def review(cli, repo, report_file, base, head, enabled, selected, candidate):
    report_file.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(report_file.parent / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selected:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = ",".join((UPSTREAM, REMOTE, LOCAL))
    result = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head, "--static-only",
         "--report-json", report_file], cwd=repo, env=env, capture_output=True, timeout=30,
    )
    assert result.returncode in (0, 1) and report_file.is_file(), result.stderr.decode()
    report = json.loads(report_file.read_text())
    assert report["target"]["commits"] == {"base": base, "head": head}
    assert not report.get("analysisCoverage"), report.get("analysisCoverage")
    findings = {}
    sources = []
    for finding in report["findings"]:
        location = finding["location"]
        rule = finding["source"]["ruleId"]
        path, line = location["path"], location["range"]["startLine"]
        findings.setdefault(rule, {}).setdefault(path, []).append(line)
        if rule == LOCAL:
            sources.append({"path": path, "line": line, "related": [
                item["path"] for item in finding.get("relatedLocations", [])]})
    assert findings.get(REMOTE) == {PIN_PATH: [4, 7], SELECTED: [17]}, findings
    assert UPSTREAM not in findings, findings
    if candidate and enabled:
        actual = findings.get(LOCAL, {})
        assert {path: sorted(lines) for path, lines in actual.items()} == {
            path: sorted(anchors) for path, anchors in EXPECTED.items()
        }, actual
        for finding in sources:
            asset = EXPECTED[finding["path"]][finding["line"]]
            assert asset in finding["related"], finding
    else:
        assert LOCAL not in findings, findings
    return {"policy_enabled": enabled, "selector": env.get("AUTOREVIEW_FIXTURE_RULE_IDS"),
            "base": base, "head": head, "findings": findings, "local_assets": sources,
            "coverage_skips": []}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    parser.add_argument("--ast-grep-dir", type=Path, default=AST_GREP)
    parser.add_argument("--candidate-sha256", help="Require exact policy findings from a newer binary")
    parser.add_argument("--candidate-commit")
    args = parser.parse_args()
    os.environ.update(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="maintenance.auto",
                      GIT_CONFIG_VALUE_0="false", GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    if args.ast_grep_dir.is_dir():
        os.environ["PATH"] = str(args.ast_grep_dir.resolve()) + os.pathsep + os.environ["PATH"]
    cli = args.cli.resolve(strict=True)
    cli_sha = sha(cli.read_bytes())
    assert cli_sha == (args.candidate_sha256 or ARCHIVED_BINARY)
    if args.candidate_commit:
        assert args.candidate_sha256 and len(args.candidate_commit) == 40
        int(args.candidate_commit, 16)
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    with tempfile.TemporaryDirectory(prefix="docker-local-tar-") as name:
        temp = Path(name)
        repo = temp / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        assets = stage_assets(repo)
        base = commit(repo, "Stage inert unchanged candidate source files")
        pins = stage_dockerfiles(repo, args.upstream)
        checks = []
        for enabled in (False, True):
            configuration(repo, enabled)
            head = commit(repo, f"Stage Dockerfiles with archive policy {'on' if enabled else 'off'}")
            for selected in (False, True):
                checks.append(review(cli, repo, temp / "report.json", base, head, enabled, selected,
                                     bool(args.candidate_sha256)))
    output = {"semgrep_pin": PIN, "pin": pins, "assets": assets, "archive_source": SOURCE,
              "cli_sha256": cli_sha, "candidate": bool(args.candidate_sha256), "runs": checks}
    if args.candidate_commit:
        output["candidate_commit"] = args.candidate_commit
    args.receipt.write_text(json.dumps(output, indent=2) + "\n")
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
