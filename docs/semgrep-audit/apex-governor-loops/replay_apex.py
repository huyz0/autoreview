"""Record archived static replay of Apex governor-limit rules."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "azure-flexible-db"))
from replay import PIN, commit, digest, git, write  # noqa: E402

CHECKPOINT = "0de360f4d1dfd4944232a13b7468ef44e3efd4df"
CLI_SHA = "2f5c2af021485baa9cabf8300c560e4d0ce2dd4f8e24e6d6a326d8e7cfae8d60"
UPSTREAM = "apex/lang/performance/ncino/operationsInLoops"
JAVA = "java-weak-hash"
DML = "apex-native-dml-in-repeated-loop-region"
SOQL = "apex-soql-in-repeated-loop-region"
SOSL = "apex-sosl-in-repeated-loop-region"
EXPECTED_NATIVE = {
    DML: {
        "pinned/AvoidNativeDmlInLoops.cls": list(range(5, 141, 9)),
        "apex/AccountAuditProbe.trigger": [4],
        "apex/DmlContexts.cls": [5, 44, 52],
    },
    SOQL: {
        "pinned/AvoidSoqlInLoops.cls": [5, 7, 14, 16, 23, 25, 32, 34],
        "apex/QueriesInLoops.cls": [5, 28, 37],
    },
    SOSL: {
        "pinned/AvoidSoslInLoops.cls": [9, 20, 31, 42],
        "apex/SearchesInLoops.cls": [5],
    },
}
AST_GREP = Path("/workspace/audit-runtime/test-tools/node_modules/@ast-grep/cli-linux-x64-gnu/ast-grep")
PINS = {
    "AvoidNativeDmlInLoops": ("avoid-native-dml-in-loops", tuple(i for n in range(5, 141, 9) for i in (n, n + 2))),
    "AvoidOperationsWithLimitsInLoops": ("avoid-operations-with-limits-in-loops",
        (6, 14, 22, 30, 37, 48, 59, 70, 81, 83, 85, 92, 94, 96, 103, 105, 107, 114, 116, 118)),
    "AvoidSoqlInLoops": ("avoid-soql-in-loops", (5, 7, 14, 16, 23, 25, 32, 34)),
    "AvoidSoslInLoops": ("avoid-sosl-in-loops", (5, 9, 16, 20, 27, 31, 38, 42)),
}
JAVA_SRC = """import java.security.MessageDigest;

public class DispatchCalibration {
    void run() throws Exception {
        MessageDigest digest = MessageDigest.getInstance("MD5");
    }
}
"""


def disable_git_maintenance():
    os.environ.update(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="maintenance.auto",
                      GIT_CONFIG_VALUE_0="false", GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")


def parser_evidence(root, ast_grep, candidate=False):
    dispatch_path = "crates/langsupport/src/lib.rs"
    symbol_path = "crates/symindex/src/extract/mod.rs"
    dispatch = git(root, "show", f"HEAD:{dispatch_path}")
    symbols = git(root, "show", f"HEAD:{symbol_path}")
    assert bool(re.search(rb"\bLanguage::Apex\b", dispatch)) == candidate
    assert not re.search(rb'(?i)\bapex\b|"cls"|"trigger"', symbols)
    version = subprocess.run([ast_grep, "--version"], capture_output=True, check=True, text=True, timeout=8)
    test = subprocess.run([ast_grep, "run", "--lang", "apex", "--pattern", "class Probe {}", "--stdin"],
                          input="public class Probe {}\n", capture_output=True, text=True, timeout=8)
    assert test.returncode == 2 and "apex is not supported" in test.stderr, test.returncode
    return {"language_dispatch_path": dispatch_path, "language_dispatch_sha256": digest(dispatch),
            "symbol_dispatch_path": symbol_path, "symbol_dispatch_sha256": digest(symbols),
            "apex_dispatch": candidate, "ast_grep_version": version.stdout.strip(),
            "ast_grep_apex_exit": test.returncode, "ast_grep_apex_diagnostic": test.stderr.splitlines()[0],
            "optional_tools_on_path": {key: bool(shutil.which(key)) for key in ("sf", "sfdx", "pmd", "semgrep")}}


def pinned_sources(repo, upstream):
    report = []
    for classname, (identifier, expected) in PINS.items():
        stem = f"{UPSTREAM}/{classname}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        fixture = git(upstream, "show", f"{PIN}:{stem}.cls")
        assert re.search(rb"\bid:\s+" + identifier.encode() + rb"\s", definition)
        assert b"- generic" in definition
        anchors = [line + 1 for line, code in enumerate(fixture.decode().splitlines(), 1)
                   if code.strip() == f"// ruleid: {identifier}"]
        clean = [line + 1 for line, code in enumerate(fixture.decode().splitlines(), 1)
                 if code.strip() == f"// ok: {identifier}"]
        assert tuple(anchors) == expected and not clean, (identifier, anchors, clean)
        path = f"pinned/{classname}.cls"
        write(repo, path, fixture)
        report.append({"upstream_path": f"{stem}.yaml", "upstream_id": identifier, "engine_language": "generic",
                       "definition_sha256": digest(definition), "raw_fixture_path": f"{stem}.cls",
                       "fixture_sha256": digest(fixture), "replay_path": path,
                       "raw_positive_lines": anchors, "raw_clean_lines": clean})
    return report


def stage_controls(repo):
    patterns = {}
    for file in sorted(Path(__file__).with_name("controls").iterdir()):
        assert file.suffix in {".trigger", ".cls"}
        body = file.read_bytes()
        path = f"apex/{file.name}"
        write(repo, path, body)
        controls = {"positive": {}, "clean": {}}
        for line, text in enumerate(body.decode().splitlines(), 1):
            if marker := re.search(r"// audit: (positive|clean) ([a-z0-9-]+)$", text):
                disposition, label = marker.groups()
                controls[disposition][label] = line + 1
        patterns[path] = {"hash": digest(body), "intended_context": controls}
    write(repo, "controls/DispatchCalibration.java", JAVA_SRC.encode())
    return patterns


def static(cli, repo, temp, base, title, selector, expected_java, expected_native=None, *, changed_lines=False):
    head = commit(repo, title)
    path = temp / "report.json"
    path.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(temp / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selector:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = selector
    command = [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
               "--static-only", "--report-json", path]
    if changed_lines:
        command.append("--changed-lines")
    proc = subprocess.run(command, cwd=repo, env=env, capture_output=True, timeout=40)
    assert path.is_file() and proc.returncode in (0, 1), (title, proc.returncode)
    report = json.loads(path.read_bytes())
    assert report["target"]["commits"] == {"base": base, "head": head}
    assert not report.get("analysisCoverage"), (title, report.get("analysisCoverage"))
    apex, other = {}, {}
    for finding in report["findings"]:
        rule = finding["source"].get("ruleId", "unknown")
        location = finding["location"]
        path = location["path"]
        destination = apex if path.endswith((".cls", ".trigger")) else other
        destination.setdefault(rule, {}).setdefault(path, []).append(location["range"]["startLine"])
    generic = {"duplicate-code-block", "duplicate-code-block-cross-file", "duplicate-code-block-normalized"}
    semantic = {rule: paths for rule, paths in apex.items() if rule not in generic}
    for paths in semantic.values():
        for lines in paths.values():
            lines.sort()
    assert semantic == (expected_native or {}), (title, semantic, expected_native)
    assert other.get(JAVA, {}) == expected_java, (title, other.get(JAVA, {}), expected_java)
    return {"label": title, "selector": selector, "base": base, "head": head,
            "coverage_skips": [], "apex_semantic_findings": semantic,
            "apex_language_agnostic_findings": {rule: paths for rule, paths in apex.items() if rule in generic},
            "supported_java_calibration": other.get(JAVA, {})}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--checkpoint", default=CHECKPOINT)
    parser.add_argument("--ast-grep", type=Path, default=AST_GREP)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--candidate", action="store_true")
    args = parser.parse_args()
    disable_git_maintenance()
    cli = args.cli.resolve(strict=True)
    cli_digest = digest(cli.read_bytes())
    ast_grep = args.ast_grep.resolve(strict=True)
    if not args.candidate:
        assert cli_digest == CLI_SHA
    assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == args.checkpoint
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    os.environ["PATH"] = str(ast_grep.parent) + os.pathsep + os.environ["PATH"]
    parsing = parser_evidence(args.checkout, ast_grep, args.candidate)
    with tempfile.TemporaryDirectory(prefix="apex-governor-control-") as directory:
        temp = Path(directory)
        repo = temp / "fixture"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Initial empty fixture")
        pins = pinned_sources(repo, args.upstream)
        controls = stage_controls(repo)
        calibration = {"controls/DispatchCalibration.java": [5]}
        if args.candidate:
            cases = [
                static(cli, repo, temp, base, "exact native Apex region rules", ",".join(EXPECTED_NATIVE),
                       calibration, EXPECTED_NATIVE),
            ]
        else:
            cases = [
                static(cli, repo, temp, base, "all native rules", None, calibration),
                static(cli, repo, temp, base, "exact supported Java comparator", JAVA, calibration),
            ]
            for _, (identifier, _) in PINS.items():
                cases.append(static(cli, repo, temp, base, f"exact unmapped Apex ID {identifier}", identifier, calibration))
    receipt = {"source_checkout": args.checkpoint, "cli_archive_source": args.checkpoint,
               "cli_sha256": cli_digest, "semgrep_pin": PIN, "parser_dispatch_evidence": parsing,
               "pins": pins, "controls": controls, "cases": cases}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
