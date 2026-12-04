"""Replay pinned and authored AWS Auto Scaling group tag policy fixtures."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ARCHIVE = "734771a886cc141dc84ccac5d4f0ee25d8a58fad"
ARCHIVE_SHA = "20d66ef59d95c131200976986149938207db5389d39d69b4114673f6fde78552"
ROOT = "terraform/aws/best-practice/missing-aws-autoscaling-tags"
RULE = "terraform-aws-autoscaling-required-tags"
RAW = "pins/autoscaling.tf"
APP = "prod/groups.tf"
JSON_APP = "prod/groups.tf.json"
OUTSIDE = "examples/groups.tf"
POLICIES = [
    {"paths": ["pins/*.tf"], "requiredKeys": ["foo"]},
    {"paths": ["prod/*"], "requiredKeys": ["Owner"]},
    {"paths": ["prod/*.tf.json"], "requiredKeys": ["CostCenter", "Owner"]},
]


def group(name, tags=""):
    return (f'resource "aws_autoscaling_group" "{name}" {{\n'
            '  min_size = 1\n  max_size = 2\n'
            '  vpc_zone_identifier = var.network_subnets\n'
            '  launch_template {\n    id = aws_launch_template.app.id\n    version = "$Latest"\n  }\n'
            f'{tags}}}\n')


TAG = '''  tag {
    key = "Owner"
    value = var.owner
    propagate_at_launch = false
  }
'''
DYNAMIC = '''  dynamic "tag" {
    for_each = var.managed_tags
    content {
      key = tag.key
      value = tag.value
      propagate_at_launch = true
    }
  }
'''
AUTHORED = "".join([
    "# expected native finding\n", group("missing"), "\n",
    group("good", TAG), "\n",
    group("opaque", DYNAMIC), "\n",
    group("legacy_good", '  tags = [{key = "Owner", value = "operations", propagate_at_launch = true}]\n'), "\n",
    "# expected native finding\n", group("legacy_missing", '  tags = [{key = "Project", value = "inventory", propagate_at_launch = true}]\n'), "\n",
    'resource "aws_launch_template" "sample" {\n  name = "example"\n}\n',
])
JSON_AUTHORED = json.dumps({"resource": {"aws_autoscaling_group": {"missing_cost_center": {
    "min_size": 1, "max_size": 2, "tag": [{"key": "Owner", "value": "operations", "propagate_at_launch": True}],
}, "both_tags": {"min_size": 1, "max_size": 2, "tag": [
    {"key": key, "value": "operations", "propagate_at_launch": True} for key in ["Owner", "CostCenter"]
]}}}}, indent=2) + "\n"


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "maintenance.auto=false", "-c", "gc.auto=0",
         "-c", "user.name=Static Fixture", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, timeout=20,
    ).stdout


def commit(repo, message):
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def locations(text, marker):
    return [i + 2 for i, line in enumerate(text.splitlines()) if line.strip() == marker]


def observe(cli, fixture, output, base, head, expected, candidate):
    env = dict(os.environ, XDG_CACHE_HOME=str(output.parent / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if candidate:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = RULE
    result = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
         "--report-json", output], cwd=fixture, env=env, capture_output=True, timeout=45,
    )
    assert output.is_file(), result.stderr.decode()
    report = json.loads(output.read_bytes())
    coverage = report.get("analysisCoverage", [])
    assert report["target"]["commits"] == {"base": base, "head": head}
    assert result.returncode == 0 and not coverage, (result.returncode, coverage)
    hits = {}
    observed_ids = set()
    for item in report["findings"]:
        rule = item["source"].get("ruleId")
        if rule:
            observed_ids.add(rule)
        if rule == RULE:
            loc = item["location"]
            hits.setdefault(loc["path"], []).append(loc["range"]["startLine"])
    assert {key: sorted(lines) for key, lines in hits.items()} == expected, hits
    return {"base": base, "head": head, "exact_findings": hits, "observed_ids": sorted(observed_ids),
            "analysis_coverage": coverage}


def replay(cli, upstream, candidate):
    with cli.open("rb") as image:
        digest = file_digest(image, "sha256").hexdigest()
    if not candidate:
        assert digest == ARCHIVE_SHA, digest
    pinned = git(upstream, "show", f"{PIN}:{ROOT}.tf")
    definition = git(upstream, "show", f"{PIN}:{ROOT}.yaml")
    assert b"id: missing-aws-autoscaling-tags" in definition
    pinned_anchors = locations(pinned.decode(), "# ruleid: missing-aws-autoscaling-tags")
    assert len(pinned_anchors) == 1, pinned_anchors
    with tempfile.TemporaryDirectory(prefix="autoreview-asg-tags-") as temp:
        fixture = Path(temp) / "source"
        fixture.mkdir()
        git(fixture, "init", "-q")
        (fixture / "README.md").write_text("Static Auto Scaling tag policy fixtures\n")
        base = commit(fixture, "Empty fixture baseline")
        sources = {RAW: pinned, APP: AUTHORED.encode(), JSON_APP: JSON_AUTHORED.encode(), OUTSIDE: group("outside").encode()}
        for path, content in sources.items():
            target = fixture / path
            target.parent.mkdir(exist_ok=True)
            target.write_bytes(content)
        off = commit(fixture, "Pinned and authored tag fixtures")
        runs = {"policy_off": observe(cli, fixture, Path(temp) / "off.json", base, off, {}, candidate)}
        if candidate:
            (fixture / ".autoreview").mkdir()
            policy = {"artifactChecks": {"terraformPolicies": {"awsAutoScalingRequiredTags": POLICIES}}}
            (fixture / ".autoreview/config.yaml").write_text(json.dumps(policy) + "\n")
            on = commit(fixture, "Select required keys for deployed groups")
            runs["policy_on"] = observe(cli, fixture, Path(temp) / "on.json", base, on, {
                RAW: pinned_anchors, APP: locations(AUTHORED, "# expected native finding"), JSON_APP: [4],
            }, candidate)
    return {"cli_commit": candidate or ARCHIVE, "cli_sha256": digest, "semgrep_pin": PIN,
            "definition_sha256": sha256(definition).hexdigest(), "pinned_markers": pinned_anchors,
            "source_sha256": {path: sha256(contents).hexdigest() for path, contents in sources.items()}, "runs": runs}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("upstream", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("--candidate-sha")
    options = parser.parse_args()
    print(json.dumps(replay(options.cli, options.upstream, options.candidate_sha), indent=2))
