#!/usr/bin/env python3
"""Replay pinned and typed React class state snapshots with static AutoReview."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
SOURCE = "aa5562c4d3af099f89951b751400adec3de25458"
ARCHIVED_BINARY = "430e5410101baf398d95f1a687b26afe70866d105f02886192418d7de0be4cc9"
UPSTREAM = "react-props-in-state"
NATIVE = "react-prop-state-stale-snapshot"
STEM = f"typescript/react/best-practice/{UPSTREAM}"
AST_GREP = Path("/workspace/audit-runtime/test-tools/node_modules/@ast-grep/cli-linux-x64-gnu")
BINDINGS = b"import React, { useState, useMemo } from 'react';\n"
EXTENSIONS = ("jsx", "tsx")
CLASSES = {
    "controls/fields.tsx": {7: ("this.props.heading", 10, "this.state.snapshot")},
    "controls/constructors.jsx": {
        6: ("incoming.title", 10, "this.state.display"),
        17: ("this.props.subtitle", 21, "this.state.display"),
    },
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args], timeout=8)


def commit(repo, label):
    git(repo, "add", "--all")
    git(repo, "-c", "user.name=Fixture Replay", "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-qm", label, "--allow-empty")
    return git(repo, "rev-parse", "HEAD").decode().strip()


def write(repo, name, data):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def fixture_path(set_name, extension):
    return f"{set_name}/{UPSTREAM}.{extension}"


def markers(raw, name):
    pattern = re.compile(rf"//\s*{name}:\s*{UPSTREAM}\s*$".encode())
    return [i + 2 for i, line in enumerate(raw.splitlines()) if pattern.search(line)]


def stage(repo, upstream):
    definition = git(upstream, "show", f"{PIN}:{STEM}.yaml")
    assert f"id: {UPSTREAM}".encode() in definition
    pins = {}
    for ext in EXTENSIONS:
        raw = git(upstream, "show", f"{PIN}:{STEM}.{ext}")
        positive, clean = markers(raw, "ruleid"), markers(raw, "ok")
        assert positive == [4, 24, 63, 69]
        assert clean == ([43, 76, 89] if ext == "jsx" else [43, 76, 89, 103])
        write(repo, fixture_path("raw", ext), raw)
        write(repo, fixture_path("imported", ext), BINDINGS + raw)
        pins[ext] = {"path": f"{STEM}.{ext}", "sha256": sha(raw),
                     "binding_adapted_sha256": sha(BINDINGS + raw),
                     "positive_marker_targets": positive, "clean_marker_targets": clean}
    for source in sorted(Path(__file__).with_name("controls").iterdir()):
        write(repo, f"controls/{source.name}", source.read_bytes())
    return {"definition": f"{STEM}.yaml", "definition_sha256": sha(definition),
            "fixtures": pins, "prepended_import": BINDINGS.decode().strip()}


def inspect(cli, repo, target, base, head, selector, candidate):
    target.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(target.parent / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selector:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = selector
    proc = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", target], cwd=repo, env=env,
        capture_output=True, timeout=30,
    )
    assert proc.returncode in (0, 1) and target.is_file(), proc.stderr.decode()
    report = json.loads(target.read_text())
    assert report["target"]["commits"] == {"base": base, "head": head}
    coverage = report.get("analysisCoverage", [])
    assert all((entry["analyzer"], entry.get("rule"), entry["reason"]) ==
               ("call-sequence", "typescript-factory-promise-unobserved",
                "typed_promise_source_unavailable") for entry in coverage), coverage
    other_ids = Counter()
    snapshots = {}
    related = []
    for finding in report["findings"]:
        rule = finding["source"]["ruleId"]
        if rule != NATIVE:
            assert rule != UPSTREAM, finding
            other_ids[rule] += 1
            continue
        loc = finding["location"]
        path, line = loc["path"], loc["range"]["startLine"]
        snapshots.setdefault(path, []).append(line)
        locations = [[ref["path"], ref["range"]["startLine"], ref["snippet"]]
                     for ref in finding.get("relatedLocations", [])]
        related.append({"path": path, "line": line, "locations": locations})
        if path in {fixture_path("imported", ext) for ext in EXTENSIONS}:
            assert locations == [[path, 62, "text"], [path, 65, "buttonText"]], finding
        if candidate and path in CLASSES:
            prop, render_line, member = CLASSES[path][line]
            assert [path, line, prop] in locations and [path, render_line, member] in locations, finding
    expected = {fixture_path("imported", ext): [64] for ext in EXTENSIONS}
    if candidate:
        expected.update({path: sorted(anchors) for path, anchors in CLASSES.items()})
    assert {path: sorted(lines) for path, lines in snapshots.items()} == expected, snapshots
    return {"selector": selector, "base": base, "head": head, "native": snapshots,
            "native_related": related, "other_rule_counts": dict(sorted(other_ids.items())),
            "coverage_skips": coverage}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--ast-grep-dir", type=Path, default=AST_GREP)
    parser.add_argument("--candidate-sha256", help="Verify the exact newer CLI with class support")
    args = parser.parse_args()
    os.environ.update(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="maintenance.auto",
                      GIT_CONFIG_VALUE_0="false", GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    if args.ast_grep_dir.is_dir():
        os.environ["PATH"] = str(args.ast_grep_dir.resolve()) + os.pathsep + os.environ["PATH"]
    cli = args.cli.resolve(strict=True)
    checksum = sha(cli.read_bytes())
    assert checksum == (args.candidate_sha256 or ARCHIVED_BINARY)
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    with tempfile.TemporaryDirectory(prefix="react-class-prop-snapshots-") as name:
        temp = Path(name)
        repo = temp / "fixture"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture")
        pins = stage(repo, args.upstream)
        head = commit(repo, "Add React prop snapshot fixtures")
        runs = [inspect(cli, repo, temp / "report.json", base, head, selector,
                        bool(args.candidate_sha256))
                for selector in (None, f"{UPSTREAM},{NATIVE}")]
    receipt = {"pin": PIN, "pins": pins, "archive_source": SOURCE, "cli_sha256": checksum,
               "candidate": bool(args.candidate_sha256), "runs": runs}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
