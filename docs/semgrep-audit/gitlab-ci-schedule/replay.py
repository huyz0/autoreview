"""Verify GitLab scheduled job rule order with the exact AutoReview CLI."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile


RULE_ID = "gitlab-ci-schedule-excluded-by-changes"
PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
UPSTREAM = "yaml/gitlab/correctness/changes-with-when-never"
CONFIG = ".gitlab-ci.yml"
EXPECTED = [[4, 7], [14, 16]]


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
         "-c", "maintenance.auto=false", "-c", "gc.auto=0", *args],
        stderr=subprocess.PIPE, timeout=12,
    )


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def observe(cli, output, path, source, label, *, initial=b"", changed=False):
    repo = output / "repo"
    git(repo, "init", "-q")
    config = repo / path
    config.parent.mkdir(parents=True, exist_ok=True)
    if initial:
        config.write_bytes(initial)
    base = commit(repo, "Fixture base")
    config.write_bytes(source)
    head = commit(repo, label)
    report_path = output / "report.json"
    command = [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
               "--aspects", "correctness", "--static-only", "--report-json", report_path]
    if changed:
        command.append("--changed-lines")
    result = subprocess.run(
        command, cwd=repo, capture_output=True, timeout=45,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=RULE_ID,
                 XDG_CACHE_HOME=str(output / "cache")),
    )
    assert report_path.is_file(), result.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"] == {"base": base, "head": head}
    assert result.returncode == 0 and not report.get("analysisCoverage"), (
        label, result.returncode, report.get("analysisCoverage"), result.stderr.decode(),
    )
    hits = []
    for item in report["findings"]:
        if item["source"].get("ruleId") != RULE_ID:
            continue
        assert item["location"]["path"] == path
        related, = item["relatedLocations"]
        assert related["path"] == path
        hits.append([item["location"]["range"]["startLine"], related["range"]["startLine"]])
    return {"case": label, "fixture_base": base, "fixture_head": head, "exact_hits": sorted(hits)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("detector_commit")
    parser.add_argument("--baseline", action="store_true")
    args = parser.parse_args()
    assert git(args.upstream, "rev-parse", "HEAD").decode().strip() == PIN
    definition = git(args.upstream, "show", f"{PIN}:{UPSTREAM}.yaml")
    pinned = git(args.upstream, "show", f"{PIN}:{UPSTREAM}.test.yaml")
    authored = Path(__file__).with_name("jobs.yml").read_bytes()
    cases = (
        ("raw pinned hidden definitions", CONFIG, pinned, [], b""),
        ("direct scheduled jobs and clean comparators", CONFIG, authored, EXPECTED, b""),
        ("unloaded YAML", "samples/example.yml", authored, [], b""),
        ("unresolved global workflow", CONFIG, b"workflow:\n  rules: [{when: never}]\n" + authored, [], b""),
        ("unresolved included configuration", CONFIG, b"include: remote.yml\n" + authored, [], b""),
        ("scheduled inclusion edited", CONFIG, authored, [EXPECTED[0]],
         authored.replace(b'$CI_PIPELINE_SOURCE == "schedule"', b'$CI_PIPELINE_SOURCE == "web"', 1)),
    )
    results = []
    with tempfile.TemporaryDirectory(prefix="autoreview-gitlab-ci-replay-") as temporary:
        for index, (label, path, source, expected, initial) in enumerate(cases):
            output = Path(temporary) / str(index)
            (output / "repo").mkdir(parents=True)
            result = observe(args.cli, output, path, source, label, initial=initial, changed=bool(initial))
            assert result["exact_hits"] == ([] if args.baseline else expected), result
            results.append(result)
    print(json.dumps({
        "detector_commit": args.detector_commit, "cli_sha256": sha256(args.cli.read_bytes()).hexdigest(),
        "rule_id": RULE_ID, "pin": PIN, "definition_sha256": sha256(definition).hexdigest(),
        "pinned_fixture_sha256": sha256(pinned).hexdigest(),
        "pinned_positive_lines": [4], "pinned_clean_lines": [17], "cases": results,
    }, indent=2))


if __name__ == "__main__":
    main()
