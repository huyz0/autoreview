#!/usr/bin/env python3
"""Adapt AutoReview's committed diff review to the ReviewBench agent contract."""

import argparse
from functools import lru_cache
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile
import time


def write_json(path, body):
    path.write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")


def git(repo, *args):
    return subprocess.run(
        ["git", *args], cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=30, check=True,
    ).stdout


def findings_for_head(report, repo, head, agent):
    @lru_cache(maxsize=None)
    def line_count(file):
        if not file or file.startswith(("/", "./")) or "\\" in file or ".." in PurePosixPath(file).parts:
            return 0
        entry = git(repo, "--literal-pathspecs", "ls-tree", head, "--", file)
        if not entry.startswith((b"100644 blob ", b"100755 blob ")):
            return 0
        return len(git(repo, "show", f"{head}:{file}").splitlines())

    findings, rejected = [], 0
    for finding in report["findings"]:
        location = finding["location"]
        first = location["range"]["startLine"]
        last = location["range"].get("endLine", first)
        path = location["path"]
        if location["side"] != "new" or not (1 <= first <= last <= line_count(path)):
            rejected += 1
            continue
        findings.append({
            "file": path, "start_line": first, "end_line": last,
            "message": finding["message"], "producer": agent,
        })
    return findings, rejected


def run(repo, binary):
    mode = os.environ.get("RB_CONFIG_MODE", "static")
    if mode not in {"static", "assisted"}:
        raise ValueError("RB_CONFIG_MODE must be static or assisted")
    backend = os.environ.get("RB_CONFIG_BACKEND")
    nwo = os.environ["RB_NWO"]
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", nwo):
        raise ValueError("RB_NWO must be owner/repository")
    base, head = os.environ["RB_BASE"], os.environ["RB_HEAD"]
    if any(not re.fullmatch(r"[0-9a-f]{40}", oid) for oid in (base, head)):
        raise ValueError("RB_BASE and RB_HEAD must be full Git SHA-1 IDs")
    pr = {
        "repo": f"https://github.com/{nwo}", "pr_number": int(os.environ["RB_PR_NUMBER"]),
        "base": base, "head": head,
    }
    agent = os.environ["RB_AGENT"]
    output = Path(os.environ["RB_OUT"])
    print(f"mode={mode}" + (f" backend={backend}" if backend else ""), flush=True)
    started = time.monotonic()
    with tempfile.TemporaryDirectory() as directory:
        report_file = Path(directory) / "report.json"
        command = [
            binary, "diff", "--base", base, "--head", head, "--expected-head", head,
            "--new-findings", "--report-json", str(report_file),
        ]
        if mode == "static":
            command.append("--static-only")
        elif backend:
            command.extend(["--backend", backend])
        result = subprocess.run(command, cwd=repo, check=False, timeout=1500)
        if not report_file.is_file():
            raise RuntimeError("AutoReview did not write a review report")
        report = json.loads(report_file.read_text(encoding="utf-8"))
    expected = {"base": base, "head": head}
    if report["target"]["commits"] != expected:
        raise RuntimeError("review report used revisions outside the benchmark case")
    findings, rejected = findings_for_head(report, repo, head, agent)
    passed = result.returncode == 0 and report["summary"]["gate"]["passed"]
    write_json(output.with_suffix(".diagnostics.json"), {
        "pr": pr, "mode": mode, "backend": backend, "complete": passed,
        "wallMs": round((time.monotonic() - started) * 1000),
        "costs": report["costs"]["total"], "validAnchors": len(findings),
        "rejectedAnchors": rejected, "coverage": report.get("analysisCoverage", []),
        "warnings": report.get("analyzerWarnings", []),
    })
    if not passed:
        raise RuntimeError("AutoReview reported incomplete coverage. See the diagnostics.")
    write_json(output, {"pr": pr, "agent": agent, "findings": findings})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path("/work/repo"))
    parser.add_argument("--autoreview", default="autoreview")
    arguments = parser.parse_args()
    run(arguments.repo, arguments.autoreview)
