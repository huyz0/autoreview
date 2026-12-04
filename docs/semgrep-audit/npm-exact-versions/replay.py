"""Replay npm exact-version policy with pinned and independent manifests."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "azure-flexible-db"))
from replay import PIN, commit, git, write  # noqa: E402

UPSTREAM = "json/npm/security/package-dependencies-check"
RULE = "npm-manifest-exact-dependency-version"
POSITIVE = [9, 11, 13, 15, 17, 19, 21, 23, 25, 27]
CLEAN = [29, 31, 33, 35, 37, 39]
REGISTRY = """{
  "dependencies": {
    "duplicate": "^1.0.0",
    "duplicate": "1.0.0",
    "overridden": "^2.0.0",
    "registry-latest": "next",
    "alias-range": "npm:@scope/dep@^1.0.0",
    "alias-exact": "npm:@scope/dep@1.0.0",
    "alias-tag": "npm:other@next",
    "workspace": "workspace:^",
    "locked": "v1.2.3",
    "git": "git+https://example.test/sources/package.git",
    "directory": ".."
  },
  "optionalDependencies": {
    "overridden": "2.0.0",
    "optional-range": "1.2.x"
  },
  "devDependencies": {
    "dev-range": "^3.0.0"
  }
}
"""
PEER = """{
  "peerDependencies": {
    "consumer": ">=2.0.0",
    "exact": "2.1.0"
  },
  "dependencies": {
    "outsider": "^1.0.0"
  }
}
"""
CONTROLS = {
    "selected/package.json": (REGISTRY, [6, 7, 9, 17]),
    "consumer/package.json": (PEER, [3]),
    "outside/package.json": (PEER, []),
    "selected/example.package.json": (REGISTRY, []),
}


def replay(cli, upstream, directory):
    repo = directory / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    base = commit(repo, "Initialize package policy fixture")
    definition = git(upstream, "show", f"{PIN}:{UPSTREAM}.yml")
    raw = git(upstream, "show", f"{PIN}:{UPSTREAM}.package.json")
    assert b"id: package-dependencies-check" in definition
    lines = raw.decode().splitlines()
    markers = tuple(
        [i + 2 for i, line in enumerate(lines) if f"{marker}: package-dependencies-check" in line]
        for marker in ("ruleid", "ok")
    )
    assert markers == (POSITIVE, CLEAN), markers
    adapted_lines = ["" if line.lstrip().startswith("//") else line for line in lines]
    assert adapted_lines[38].strip().startswith('"@npm/package1":')
    assert adapted_lines[38].rstrip().endswith(",")
    adapted_lines[38] = adapted_lines[38].rstrip().removesuffix(",")
    manifest = ("\n".join(adapted_lines) + "\n").encode()
    json.loads(manifest)
    raw_path = "raw/package-dependencies-check.package.json"
    adapted_path = "adapted/package.json"
    write(repo, raw_path, raw)
    write(repo, adapted_path, manifest)
    for path, (source, _) in CONTROLS.items():
        write(repo, path, source.encode())
    policy_off = commit(repo, "Stage pinned and independent package manifests")
    off = observe(cli, directory, repo, base, policy_off, "off")
    assert off == {}, off
    scopes = [
        {"paths": ["adapted/**", "selected/**", "raw/**"], "groups": ["dependencies"]},
        {"paths": ["selected/**"], "groups": ["optionalDependencies"]},
        {"paths": ["consumer/**"], "groups": ["peerDependencies"]},
    ]
    write(repo, ".autoreview/config.yaml",
          (json.dumps({"artifactChecks": {"npmExactDependencyVersions": scopes}}) + "\n").encode())
    policy_on = commit(repo, "Select exact dependency versions by manifest group")
    on = observe(cli, directory, repo, base, policy_on, "on")
    expected = {adapted_path: POSITIVE} | {path: hits for path, (_, hits) in CONTROLS.items() if hits}
    assert on == expected, (on, expected)
    return {
        "upstream_commit": PIN,
        "definition_sha256": hashlib.sha256(definition).hexdigest(),
        "raw_fixture": {"path": raw_path, "sha256": hashlib.sha256(raw).hexdigest()},
        "adapted_fixture": {"path": adapted_path, "sha256": hashlib.sha256(manifest).hexdigest(),
                            "positive": POSITIVE, "clean": CLEAN},
        "controls": {path: {"sha256": hashlib.sha256(source.encode()).hexdigest(), "positive": positive}
                     for path, (source, positive) in CONTROLS.items()},
        "policy_off": off,
        "policy_on": on,
    }


def observe(cli, directory, repo, base, head, label):
    output = directory / f"{label}.json"
    env = dict(os.environ, XDG_CACHE_HOME=str(directory / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    result = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", output],
        cwd=repo, env=env, capture_output=True, timeout=60,
    )
    assert output.is_file() and result.returncode in (0, 1), (label, result.stderr.decode())
    report = json.loads(output.read_bytes())
    assert report["target"]["commits"] == {"base": base, "head": head}
    assert not any(issue.get("rule") == RULE for issue in report.get("analysisCoverage", []))
    observed = {}
    for item in report["findings"]:
        if item["source"].get("ruleId") == RULE:
            location = item["location"]
            observed.setdefault(location["path"], []).append(location["range"]["startLine"])
    return {path: sorted(lines) for path, lines in observed.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-npm-exact-versions-") as directory:
        receipt = replay(args.cli.resolve(), args.upstream.resolve(), Path(directory))
    args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print("Verified ten pinned positives, six clean markers, and four independent controls")


if __name__ == "__main__":
    main()
