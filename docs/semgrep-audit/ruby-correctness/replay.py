"""Inspect pinned Ruby fixtures and run exact current AutoReview native selections."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from matrix import CONTROLS, RAW

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CHECKPOINT = "2defa0ef2bfe3e408f82f196c74d1b223bf86727"
ARCHIVE_COMMIT = "d2d645011b38c6f87d57ff45190c56ee80bdbbdb"
ARCHIVE_SHA = "10cdf604b4d1ff39243a858f4117e0980a2789a4854a1c1d04973336e78676c8"
CONFIG_RULE = "rails-detailed-exceptions-enabled"
CALLBACK_RULE = "ruby-rails-skip-forgery-protection"
BASELINE_PATHS = (
    "crates/core/src/analyzers/framework_checks/rails_config.rs",
    "crates/core/src/analyzers/framework_checks/rails_config",
    "crates/core/src/analyzers/framework_checks/ruby_syntax.rs",
    "crates/core/src/analyzers/dataflow_check/ruby.rs",
    "crates/core/src/analyzers/dataflow_check/ruby",
    "crates/core/rules-builtin/ruby",
)


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def write(repo, path, data):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def commit(repo, label):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", label)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def stage(repo, upstream):
    receipts, control_receipts = [], {}
    for stem, rule_id, destination, candidate_id in RAW:
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, "show", f"{PIN}:{stem}.rb")
        assert re.search(rb"\bid:\s*" + rule_id.encode() + rb"\b", definition)
        path = f"samples/pinned/{destination}"
        write(repo, path, source)
        anchors = {}
        for marker in ("ruleid", "ok"):
            pattern = re.compile(rf"#\s*{marker}:\s*{re.escape(rule_id)}\b")
            anchors[marker] = [line + 1 for line, value in enumerate(source.decode().splitlines(), 1)
                               if pattern.search(value)]
        assert anchors["ruleid"] and anchors["ok"], (rule_id, anchors)
        receipts.append({
            "upstream_definition": f"{stem}.yaml", "upstream_id": rule_id,
            "definition_sha256": digest(definition), "fixture_source": f"{stem}.rb",
            "fixture_sha256": digest(source), "replay_path": path,
            "pinned_marker_anchors": anchors, "proposed_native_id": candidate_id,
        })
    for destination, source in sorted(CONTROLS.items()):
        path = f"samples/controls/{destination}"
        write(repo, path, source.encode())
        anchors = {}
        for line, value in enumerate(source.splitlines(), 1):
            marker = re.search(r"# hit ([a-z][a-z0-9-]+)$", value)
            if marker:
                anchors.setdefault(marker[1], []).append(line)
        control_receipts[path] = {"sha256": digest(source.encode()), "proposed_hits": anchors}
    return receipts, control_receipts


def replay(cli, repo, output, base, head, rule):
    report_path = output / "report.json"
    report_path.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(output / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if rule:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = rule
    result = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report_path],
        cwd=repo, env=env, capture_output=True, timeout=45,
    )
    assert report_path.is_file(), result.stderr.decode()
    assert result.returncode in (0, 1), result.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"]["head"] == head
    hits = {}
    for finding in report["findings"]:
        location = finding["location"]
        native_id = finding["source"].get("ruleId", "unknown")
        hits.setdefault(native_id, {}).setdefault(location["path"], []).append(
            location["range"]["startLine"]
        )
    return {"selector": rule, "fixture_commit": head,
            "analysis_coverage": report.get("analysisCoverage", []),
            "native_hits": {native: {path: sorted(lines) for path, lines in sites.items()}
                            for native, sites in hits.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("upstream", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("checkout", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--candidate", metavar="DETECTOR_COMMIT")
    args = parser.parse_args()
    cli_hash = digest(args.cli.read_bytes())
    assert git(args.upstream, "rev-parse", "HEAD").decode().strip() == PIN
    comparison = {}
    if args.candidate:
        assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == args.candidate
    else:
        assert cli_hash == ARCHIVE_SHA
        assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == CHECKPOINT
        comparison = {
            path: git(args.checkout, "rev-parse", f"{CHECKPOINT}:{path}").decode().strip()
            for path in BASELINE_PATHS
        }
        for path, current in comparison.items():
            assert git(args.checkout, "rev-parse", f"{ARCHIVE_COMMIT}:{path}").decode().strip() == current
    new_rules = {"ruby-integer-division-by-zero", "rails-format-validation-incomplete-anchors"}
    with tempfile.TemporaryDirectory(prefix="autoreview-ruby-correctness-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        pinned, controls = stage(repo, args.upstream)
        head = commit(repo, "Pinned Ruby and Rails correctness with bounded scopes")
        selectors = [None, CONFIG_RULE, CALLBACK_RULE]
        if args.candidate:
            selectors.extend(sorted(new_rules))
        cases = [replay(args.cli, repo, output, base, head, rule) for rule in selectors]
    coverage = [{
        "analyzer": "dataflow", "reason": "unsupported_ruby_flow", "scope": "function",
        "path": "samples/controls/app/controllers/catalogue_controller.rb", "line": 12,
        "rule": "ruby-rails-request-to-render-path",
        "detail": "Ruby dataflow cannot analyze binary on this path.",
    }]
    for case in cases:
        assert case["analysis_coverage"] == coverage, case["analysis_coverage"]
    for case_config in cases[:2]:
        assert case_config["native_hits"].get(CONFIG_RULE) == {
            "samples/pinned/config/environments/production.rb": [6],
            "samples/controls/config/environments/production.rb": [2],
        }, case_config["native_hits"].get(CONFIG_RULE)
    assert cases[2]["native_hits"].get(CALLBACK_RULE) == {
        "samples/controls/app/controllers/csrf_marker_controller.rb": [2],
    }, cases[2]["native_hits"].get(CALLBACK_RULE)
    if args.candidate:
        for rule in sorted(new_rules):
            expected = {
                fixture["replay_path"]: fixture["pinned_marker_anchors"]["ruleid"]
                for fixture in pinned if fixture["proposed_native_id"] == rule
            }
            expected.update({
                path: info["proposed_hits"][rule] for path, info in controls.items()
                if rule in info["proposed_hits"]
            })
            exact = next(case for case in cases if case["selector"] == rule)
            for case in (cases[0], exact):
                assert case["native_hits"].get(rule, {}) == expected, (rule, case["native_hits"], expected)
    receipt = {
        "semgrep_pin": PIN, "source_checkpoint": CHECKPOINT,
        "test_built_detector_commit": args.candidate or ARCHIVE_COMMIT, "test_built_cli_sha256": cli_hash,
        "identical_source_and_rule_tree_objects": comparison,
        "pinned_fixtures": pinned, "supplemental_controls": controls, "cases": cases,
    }
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
