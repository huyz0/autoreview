"""Verify minimum release-age policies for pinned pnpm and Yarn fixtures."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "azure-flexible-db"))
from replay import PIN, commit, git, write  # noqa: E402

SPECS = {
    "pnpm": (
        "pnpm-missing-minimum-release-age", "pnpm-minimum-release-age", "pnpm-workspace.yaml",
        "pnpm@10.26.0", "pnpmMinimumDays", "pnpm-workspace-minimum-release-age-policy",
        "pnpm-release-age-gate-disabled", "minimumReleaseAge: 0",
        [11, 15, 19, 33, 39, 44, 50], [3, 7, 25],
    ),
    "yarn": (
        "yarn-missing-minimal-age-gate", "yarn-missing-minimal-age-gate", ".yarnrc.yml",
        "yarn@4.15.0", "yarnMinimumDays", "yarn-project-minimum-release-age-policy",
        "yarn-explicit-minimal-release-age-disabled", 'npmMinimalAgeGate: "0d"',
        [3, 19, 23, 27, 31, 35, 59, 67, 72, 79, 86, 92, 99, 112, 128, 138],
        [7, 11, 15, 41, 46, 53, 107, 120],
    ),
}
CONTROLS = {
    "pnpm-invalid": ("pnpm", "pnpm@10.26.0", 'minimumReleaseAge: "10079"\n', 1),
    "pnpm-old": ("pnpm", "pnpm@10.15.0", "minimumReleaseAge: 1\n", None),
    "pnpm-below": ("pnpm", "pnpm@11.2.0", "minimumReleaseAge: 10079\n", 1),
    "pnpm-inherited": ("pnpm", "pnpm@10.26.0", "include: parent.yaml\nminimumReleaseAge: 1\n", None),
    "yarn-minutes": ("yarn", "yarn@4.15.0", "npmMinimalAgeGate: 10080\n", None),
    "yarn-seconds": ("yarn", "yarn@4.15.0", "npmMinimalAgeGate: 604799s\n", 1),
    "yarn-fraction": ("yarn", "yarn@4.15.0", "npmMinimalAgeGate: .5w\n", 1),
    "yarn-environment": ("yarn", "yarn@4.15.0", 'npmMinimalAgeGate: "${YARN_RELEASE_GATE}"\n', None),
    "yarn-explicit-early-version": ("yarn", "yarn@4.12.0", "npmMinimalAgeGate: 0\n", 1),
    "yarn-old": ("yarn", "yarn@4.9.0", "npmMinimalAgeGate: 1d\n", None),
}


def observe(cli, repo, base, head, path, ids, mode):
    output = repo / f"{mode}.json"
    env = dict(os.environ, XDG_CACHE_HOME=str(repo.parent / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", output],
        cwd=repo, env=env, capture_output=True, timeout=45,
    )
    assert output.is_file() and run.returncode in (0, 1), (repo.name, mode, run.returncode)
    report = json.loads(output.read_bytes())
    assert report["target"]["commits"] == {"base": base, "head": head}
    matches = {}
    for item in report["findings"]:
        rule = item["source"].get("ruleId")
        if rule in ids:
            loc = item["location"]
            assert loc["path"] == path, (repo.name, mode, loc)
            assert [related["path"] for related in item["relatedLocations"]] == ["package.json"], repo.name
            matches.setdefault(rule, []).append(loc["range"]["startLine"])
    return matches


def inspect(cli, root, label, spec, version, content):
    _, _, path, _, setting, policy, zero, *_ = spec
    repo = root / label
    repo.mkdir()
    git(repo, "init", "-q")
    base = commit(repo, "Initialize package manager replay")
    write(repo, "package.json", json.dumps({"packageManager": version}).encode())
    write(repo, path, content.encode())
    off = commit(repo, "Stage package manager pin and release age")
    existing = observe(cli, repo, base, off, path, {policy, zero}, "off")
    config = {"artifactChecks": {"dependencyReleaseAge": {setting: 7}}}
    write(repo, ".autoreview/config.yaml", (json.dumps(config) + "\n").encode())
    on = commit(repo, "Require a seven-day minimum")
    return existing, observe(cli, repo, base, on, path, {policy, zero}, "on")


def pinned(cli, upstream, root):
    result = {}
    for manager, spec in SPECS.items():
        family, upstream_id, _, version, _, policy, zero, zero_text, positive, clean = spec
        stem = f"package_managers/{manager}/{family}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        fixture = git(upstream, "show", f"{PIN}:{stem}.test.yaml")
        assert f"id: {upstream_id}".encode() in definition
        lines = fixture.decode().splitlines(keepends=True)
        markers = tuple(
            [i + 2 for i, line in enumerate(lines) if f"{marker}: {upstream_id}" in line]
            for marker in ("ruleid", "ok")
        )
        assert markers == (positive, clean), (manager, markers)
        starts = [i for i, line in enumerate(lines) if re.fullmatch(r"---\s*", line)]
        assert starts[0] == 0, manager
        cases = []
        for start, end in zip(starts, starts[1:] + [len(lines)]):
            content = "".join(lines[start+1:end])
            hits = [line for line in positive if start+1 < line <= end]
            assert len(hits) <= 1
            limitations, expected_off, expected_on = {}, {}, {}
            if hits:
                line = hits[0]
                if manager == "yarn" and re.search(r"^yarnPath:", content, re.MULTILINE):
                    limitations[str(line)] = "yarnPath overrides the pinned Yarn version"
                elif zero_text in content:
                    expected_off = expected_on = {zero: [line-start-1]}
                else:
                    expected_on = {policy: [line-start-1]}
            off, on = inspect(cli, root, f"{manager}-{start+1}", spec, version, content)
            assert (off, on) == (expected_off, expected_on), (manager, start, off, on, expected_off, expected_on)
            cases.append({
                "first_source_line": start+2,
                "source_sha256": hashlib.sha256(content.encode()).hexdigest(),
                "raw_positive": hits, "expected_unmatched_positive": limitations,
                "policy_off": off, "policy_on": on,
            })
        result[manager] = {
            "definition_sha256": hashlib.sha256(definition).hexdigest(),
            "fixture_sha256": hashlib.sha256(fixture).hexdigest(),
            "documents": cases,
        }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve()
    with tempfile.TemporaryDirectory(prefix="autoreview-js-release-age-") as directory:
        root = Path(directory)
        pins = pinned(cli, args.upstream.resolve(), root)
        controls = {}
        for name, (manager, version, content, hit) in CONTROLS.items():
            spec = SPECS[manager]
            off, on = inspect(cli, root, name, spec, version, content)
            assert off == {} and on == ({spec[5]: [hit]} if hit else {}), (name, off, on)
            controls[name] = {"version": version, "source_sha256": hashlib.sha256(content.encode()).hexdigest(),
                              "policy_off": off, "policy_on": on}
    receipt = {"upstream_commit": PIN, "pins": pins, "controls": controls}
    args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(f"Verified pinned pnpm and Yarn release-age fixtures and {len(controls)} controls")


if __name__ == "__main__":
    main()
