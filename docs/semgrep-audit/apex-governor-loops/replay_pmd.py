"""Replay the Apex packet with the verified standalone PMD distribution."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True
from replay_apex import PIN, disable_git_maintenance, git, pinned_sources, stage_controls  # noqa: E402

VERSION = "7.29.0"
ZIP_SHA = "d27177c185b837fa57f097e482d1253468aa035379c5eb2671fa0a279109b179"
RULE = "OperationWithLimitsInLoop"
RULESET = f"category/apex/performance.xml/{RULE}"
OPTIONS = ["--rulesets", RULESET, "--format", "json", "--threads", "1",
           "--no-cache", "--no-progress", "--debug"]


def pinned_pmd(distribution):
    with distribution.open("rb") as archive:
        checksum = hashlib.file_digest(archive, "sha256").hexdigest()
    assert checksum == ZIP_SHA, checksum
    install = distribution.with_name(f"pmd-bin-{VERSION}")
    prefix = f"{install.name}/"
    with zipfile.ZipFile(distribution) as archive:
        executable_paths = {"bin/pmd"}
        executable_paths.update(name.removeprefix(prefix) for name in archive.namelist()
                                if name.startswith(f"{prefix}lib/") and name.endswith(".jar"))
        assert {f"lib/pmd-apex-{VERSION}.jar", f"lib/pmd-cli-{VERSION}.jar"} <= executable_paths
        assert {str(jar.relative_to(install)) for jar in (install / "lib").glob("*.jar")} == executable_paths - {"bin/pmd"}
        for path in sorted(executable_paths):
            assert (install / path).read_bytes() == archive.read(prefix + path), path
    return install / "bin/pmd"


def comparison(pins, controls, findings):
    comparisons = {}
    for pin in pins:
        path = pin["replay_path"]
        expected = set(pin["raw_positive_lines"])
        actual = {finding["beginline"] for finding in findings.get(path, [])}
        comparisons[pin["upstream_id"]] = {
            "path": path,
            "annotated_lines": sorted(expected),
            "matched_annotated_lines": sorted(expected & actual),
            "missed_annotated_lines": sorted(expected - actual),
            "other_reported_lines": sorted(actual - expected),
        }

    authored = {}
    for path, control in controls.items():
        actual = {finding["beginline"] for finding in findings.get(path, [])}
        declared = control["intended_context"]
        authored[path] = {
            "matched_positives": {label: line for label, line in declared["positive"].items() if line in actual},
            "missed_positives": {label: line for label, line in declared["positive"].items() if line not in actual},
            "reported_clean_controls": {label: line for label, line in declared["clean"].items() if line in actual},
            "quiet_clean_controls": {label: line for label, line in declared["clean"].items() if line not in actual},
            "other_reported_lines": sorted(actual - set(declared["positive"].values()) - set(declared["clean"].values())),
        }
    return comparisons, authored


def replay(pmd, upstream, root):
    pins = pinned_sources(root, upstream)
    controls = stage_controls(root)
    paths = sorted([pin["replay_path"] for pin in pins] + list(controls))
    inputs = root / "inputs.txt"
    inputs.write_text("\n".join(paths) + "\n")
    env = dict(os.environ)
    for key in ("PMD_APEX_ROOT_DIRECTORY", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"):
        env.pop(key, None)
    env["PMD_JAVA_OPTS"] = "-XX:ActiveProcessorCount=2"
    version = subprocess.run([pmd, "--version"], env=env, capture_output=True, check=True, text=True, timeout=10)
    assert f"PMD {VERSION}" in version.stdout, version.stdout
    proc = subprocess.run([pmd, "check", "--file-list", inputs.name, *OPTIONS], cwd=root, env=env,
                          capture_output=True, text=True, timeout=25)
    assert proc.returncode in (0, 4, 5), proc.stderr
    report = json.loads(proc.stdout)
    assert report["pmdVersion"] == VERSION
    findings = {}
    for item in report["files"]:
        filename = Path(item["filename"])
        path = str(filename.relative_to(root) if filename.is_absolute() else filename)
        findings[path] = item["violations"]
    assert set(findings) <= set(paths), sorted(findings)
    for violations in findings.values():
        assert all(violation["rule"] == RULE for violation in violations)
    comparisons, authored = comparison(pins, controls, findings)
    diagnostics = proc.stderr.replace(str(root) + "/", "")
    processed = re.findall(r"Processing file \(lang: apex\+version:67\): (.+)", diagnostics)
    return {
        "semgrep_pin": PIN,
        "distribution_sha256": ZIP_SHA,
        "runtime": version.stdout.strip().splitlines()[-2:],
        "command_options": ["--file-list", inputs.name, *OPTIONS],
        "java_options": env["PMD_JAVA_OPTS"],
        "exit": proc.returncode,
        "staged_apex_paths": paths,
        "processed_apex_paths": sorted(processed),
        "parse_processing_errors": report["processingErrors"],
        "configuration_errors": report["configurationErrors"],
        "suppressed_violations": report["suppressedViolations"],
        "pins": pins,
        "controls": controls,
        "matched_pins": comparisons,
        "matched_controls": authored,
        "findings": findings,
        "warnings": [line for line in diagnostics.splitlines() if line.startswith(("[WARN]", "[ERROR]"))],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("distribution", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    disable_git_maintenance()
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    pmd = pinned_pmd(args.distribution.resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="apex-governor-pmd-") as directory:
        receipt = replay(pmd, args.upstream, Path(directory))
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    assert receipt["exit"] == 4
    assert receipt["processed_apex_paths"] == receipt["staged_apex_paths"]
    assert not receipt["parse_processing_errors"] and not receipt["configuration_errors"]


if __name__ == "__main__":
    main()
