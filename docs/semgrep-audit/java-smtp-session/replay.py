"""Replay the pinned SMTP definition and package-bound mail-session controls."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import FILES, PROJECTS


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CHECKPOINT = "e318eefa99192130e02f26bc2d6120dfdc2a0a66"
CLI_SHA = "6c1b84a023c37887c03e5c82518ee6f160ef4b19f6e055a5f736c4821746a5f4"
RULE = "insecure-smtp-connection"
CANDIDATE = "java-commons-email-smtp-hostname-verification-disabled"
STEM = f"java/lang/security/audit/{RULE}"
ADJACENT = (
    "java-tls-verification-disabled",
    "java-jsse-client-obsolete-tls-protocol",
    "java-plain-socket-cleartext-write",
)
PRELUDE = b"""package audit.bound;

import org.apache.commons.mail.DefaultAuthenticator;
import org.apache.commons.mail.Email;
import org.apache.commons.mail.EmailException;
import org.apache.commons.mail.SimpleEmail;

"""


def digest(data):
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def git(root, *args):
    return subprocess.run(
        ["git", "-C", root, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
         "-c", "maintenance.auto=false", "-c", "gc.auto=0", *args],
        env=dict(os.environ, GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
                 GIT_COMMITTER_DATE="2026-01-01T00:00:00Z"),
        capture_output=True, check=True, timeout=20,
    ).stdout


def commit(root, message):
    git(root, "add", "--all")
    git(root, "commit", "--allow-empty", "-qm", message)
    return git(root, "rev-parse", "HEAD").decode().strip()


def put(root, path, source):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source.encode() if isinstance(source, str) else source)


def report(cli, output, name, before, after, candidate=False):
    root = output / name
    root.mkdir()
    git(root, "init", "-q")
    for path, source in before.items():
        put(root, path, source)
    base = commit(root, f"Base for {name}")
    for path, source in after.items():
        put(root, path, source)
    head = commit(root, f"Static SMTP replay for {name}")
    receipt = output / (name + ".json")
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--aspects", "security", "--report-json", receipt],
        cwd=root, env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache"),
                           AUTOREVIEW_FIXTURE_RULE_IDS=",".join((*ADJACENT, CANDIDATE) if candidate else ADJACENT)),
        capture_output=True, timeout=80,
    )
    assert receipt.is_file(), run.stderr.decode(errors="replace")
    data = json.loads(receipt.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}, data["target"]
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode(errors="replace"))
    findings = []
    for item in data["findings"]:
        loc = item["location"]
        findings.append({"rule": item["source"].get("ruleId"), "tool": item["source"]["tool"],
                         "path": loc["path"], "line": loc["range"]["startLine"]})
    assert not any(item["rule"] in ADJACENT for item in findings), findings
    hits = [(item["path"], item["line"]) for item in findings if item["rule"] == CANDIDATE]
    expected = [("legacy/src/main/java/audit/delivery/Delivery.java", 235)] if candidate and name == "authored" else []
    assert hits == expected, (name, hits)
    assert not coverage, (name, coverage)
    return {"base": base, "head": head, "analysis_coverage": coverage,
            "findings": sorted(findings, key=lambda item: (item["path"], item["line"], item["rule"] or "")),
            "finding_counts": Counter(item["rule"] or "unmapped" for item in findings)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--candidate-sha")
    args = parser.parse_args()
    assert git(args.upstream, "rev-parse", "HEAD").decode().strip() == PIN
    with args.cli.open("rb") as binary:
        cli_sha = hashlib.file_digest(binary, "sha256").hexdigest()
    if not args.candidate_sha:
        assert cli_sha == CLI_SHA, cli_sha

    raw = git(args.upstream, "show", f"{PIN}:{STEM}.java")
    definition = git(args.upstream, "show", f"{PIN}:{STEM}.yaml")
    assert re.search(rb"\bid:\s*" + RULE.encode() + rb"[ \t]*$", definition, re.MULTILINE)
    assert raw.count(b"String password) {") == 2
    bound = PRELUDE + raw.replace(b"String password) {", b"String password) throws EmailException {")
    raw_path = "upstream/raw/Cls.java"
    bound_path = "legacy/src/main/java/audit/bound/Cls.java"
    positives = [index + 2 for index, line in enumerate(raw.splitlines())
                 if re.search(rb"//\s*ruleid:\s*" + RULE.encode() + rb"\s*$", line)]
    assert positives == [15] and raw.splitlines()[28].strip() == b"email.send();"
    offset = PRELUDE.count(b"\n")
    pin = {"upstream_definition": STEM + ".yaml", "upstream_fixture": STEM + ".java",
           "upstream_rule_id": RULE, "mapped_native_rule_ids": [],
           "definition_sha256": digest(definition), "raw_sha256": digest(raw),
           "bound_sha256": digest(bound), "raw_path": raw_path, "bound_path": bound_path,
           "raw_positive_statement_lines": positives, "bound_positive_statement_lines": [15 + offset],
           "raw_unmarked_clean_statement_lines": [29], "bound_unmarked_clean_statement_lines": [29 + offset],
           "bound_prefix_lines": offset, "bound_throws_additions_at_raw_lines": [5, 18]}
    controls = {path: {
        "sha256": digest(source),
        "anchors": [{"line": idx, "contract": line.partition("// control: ")[2]}
                    for idx, line in enumerate(source.splitlines(), 1) if "// control: " in line],
    } for path, source in FILES.items()}
    candidate = bool(args.candidate_sha)
    with tempfile.TemporaryDirectory(prefix="autoreview-java-smtp-") as directory:
        output = Path(directory)
        result = {"semgrep_pin": PIN, "detector_commit": args.candidate_sha or CHECKPOINT, "cli_sha256": cli_sha,
                  "compared_adjacent_rule_ids": ADJACENT, "pinned": pin, "controls": controls,
                  "project_manifests": {path: digest(source) for path, source in PROJECTS.items()},
                  "runs": {
                      "raw": report(args.cli, output, "raw", {}, {raw_path: raw}, candidate),
                      "bound": report(args.cli, output, "bound", {"legacy/pom.xml": PROJECTS["legacy/pom.xml"]},
                                      {bound_path: bound}, candidate),
                      "authored": report(args.cli, output, "authored", PROJECTS, FILES, candidate),
                  }}
    if args.compare:
        assert json.loads(json.dumps(result)) == json.loads(args.compare.read_bytes()), "Receipt differs"
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
