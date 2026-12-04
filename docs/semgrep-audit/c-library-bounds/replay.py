"""Replay pinned C library bounds findings against one built AutoReview CLI."""

import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

shared = runpy.run_path(str(Path(__file__).resolve().parents[1] / "express-session-cookie-policy/replay.py"))
git, put, commit, safe_environment = (shared[name] for name in ("git", "put", "commit", "safe_environment"))

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
STEM = "c/lang/security"
SCAN = "c-stdin-scan-exceeds-array"
COPY = "c-string-copy-exceeds-array"
APPEND = "c-string-append-exceeds-array"
RULES = {SCAN, COPY, APPEND}
PINS = ["insecure-use-scanf-fn", "insecure-use-strcat-fn", "insecure-use-string-copy-fn"]
CONTROLS = {
    "controls/checks.c": """#include <stdio.h>
#include <string.h>

void check_scans(void) {
    char text[6];
    scanf("%6s", text); // finding: scan
    scanf("%7c", text); // finding: scan
    scanf("%5s", text);
    scanf("%6c", text);
}

void check_copies(const char *input) {
    char literal[] = "note";
    strcpy(literal, "notes"); // finding: copy
    char bounded[5];
    strncpy(bounded, input, 6); // finding: copy
    strncpy(bounded, input, 5);
    strcpy(bounded, "note");
}

void check_appends(void) {
    char text[5] = "one";
    strcat(text, "two"); // finding: append
    char bounded[5] = "one";
    strncat(bounded, "two", 2); // finding: append
    char enough[5] = "one";
    strncat(enough, "two", 1);
    char changed[5] = "one";
    changed[1] = 0;
    strcat(changed, "two");
}
""",
    "controls/shadow.c": """#include <stdio.h>
#include <string.h>
#define scanf read_value
#define strcpy copy_value
#define strcat append_value
void wrappers(void) {
    char buffer[4] = "a";
    scanf("%s", buffer);
    strcpy(buffer, "notes");
    strcat(buffer, "notes");
}
""",
}


def stage_pins(repo, upstream, env):
    pins = {}
    for rule in PINS:
        definition = git(upstream, env, "show", f"{PIN}:{STEM}/{rule}.yaml")
        fixture = git(upstream, env, "show", f"{PIN}:{STEM}/{rule}.c")
        assert re.search(rb"^\s*(?:- )?id: " + rule.encode() + rb"\s*$", definition, re.MULTILINE)
        labels = {"ruleid": [], "ok": []}
        for line, source in enumerate(fixture.decode().splitlines(), 1):
            match = re.fullmatch(rf"\s*//\s*(ruleid|ok):\s*{rule}\s*", source)
            if match:
                labels[match[1]].append(line + 1)
        put(repo, f"pins/{rule}.c", fixture)
        pins[rule] = {"definition_sha256": sha256(definition).hexdigest(),
                      "source_sha256": sha256(fixture).hexdigest(), "annotation_targets": labels}
    return pins


def replay(cli, repo, report, env, base, head):
    env = dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(RULES)),
               XDG_CACHE_HOME=str(report.parent / "cache"))
    scan = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
         "--report-json", report],
        cwd=repo, env=env, capture_output=True, timeout=60,
    )
    assert report.is_file(), scan.stderr.decode()
    data = json.loads(report.read_bytes())
    assert scan.returncode == 0 and not data.get("analysisCoverage"), (
        data.get("analysisCoverage"), scan.stderr.decode())
    assert data["target"]["commits"] == {"base": base, "head": head}
    found, evidence = {}, []
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in RULES:
            primary = finding["location"]
            path, line = primary["path"], primary["range"]["startLine"]
            found.setdefault(rule, {}).setdefault(path, []).append(line)
            related = [item["range"]["startLine"] for item in finding.get("relatedLocations", [])]
            assert related, (rule, path, line)
            evidence.append({"rule": rule, "path": path, "line": line, "related_lines": related})
    for paths in found.values():
        for lines in paths.values():
            lines.sort()
    expected = {SCAN: {"pins/insecure-use-scanf-fn.c": [8]}, COPY: {}, APPEND: {}}
    for path, source in CONTROLS.items():
        for kind, rule in (("scan", SCAN), ("copy", COPY), ("append", APPEND)):
            hits = [i for i, line in enumerate(source.splitlines(), 1)
                    if line.endswith(f"// finding: {kind}")]
            if hits:
                expected[rule][path] = hits
    assert found == expected, (found, expected)
    return sorted(evidence, key=lambda finding: (finding["rule"], finding["path"], finding["line"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    env = safe_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-c-bounds-") as folder:
        stage = Path(folder)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Static C library buffer bounds fixtures\n")
        base = commit(repo, env, "Empty fixture baseline")
        pins = stage_pins(repo, args.upstream, env)
        for path, source in CONTROLS.items():
            put(repo, path, source)
        head = commit(repo, env, "Stage pinned C fixtures and independent controls")
        findings = replay(args.cli, repo, stage / "report.json", env, base, head)
    print(json.dumps({"semgrep_pin": PIN, "cli_sha256": digest, "base": base, "head": head,
                      "pins": pins, "controls_sha256": {
                          p: sha256(s.encode()).hexdigest() for p, s in CONTROLS.items()},
                      "findings": findings}, indent=2))


if __name__ == "__main__":
    main()
