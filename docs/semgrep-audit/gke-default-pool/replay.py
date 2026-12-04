"""Compare exact GKE metadata/identity behavior of the archived AutoReview CLI."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from matrix import CLUSTER, HISTORICAL, IDENTITY_IDS, INPUTS, METADATA, MODERN, OPERATIONS, POOL, RAW

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
SOURCE = "bde00596c9f62cf586b4adb3b0cfe13f5bea23df"
CLI_SHA = "6f5e81def4a005e131eea24b1d9273b5b60fcdcd9b92ff7a4f01afdcfd5032e0"


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, "-c", "user.name=Fixture replay", "-c",
                                    "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
                                    *args], stderr=subprocess.PIPE)


def write(repo, path, content):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)


def commit(repo, label):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", label)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def stage(repo, upstream, *, no_default_fixed):
    pins, controls, unconditional, on, kinds = [], {}, {}, {}, {}
    for relative, positives, clean, baseline, scoped in RAW:
        stem = f"terraform/gcp/{relative}"
        rule = Path(relative).name
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        fixture = git(upstream, "show", f"{PIN}:{stem}.tf")
        assert re.search(rb"\bid:\s*" + rule.encode() + rb"\s", definition)
        lines = fixture.decode().splitlines()
        for label, expected in (("ruleid", positives), ("ok", clean)):
            found = tuple(index + 2 for index, line in enumerate(lines) if line == f"# {label}: {rule}")
            assert found == expected, (rule, label, found, expected)
        path = f"pinned/{rule}/main.tf"
        write(repo, path, fixture)
        kinds[path] = POOL if "nodepool" in rule else CLUSTER
        for native, hits in baseline.items():
            unconditional.setdefault(native, {})[path] = hits
        for native, hits in scoped.items():
            on.setdefault(native, {})[path] = hits
        pins.append({"upstream_definition": f"{stem}.yaml", "upstream_id": rule,
                     "definition_sha256": digest(definition), "fixture_path": f"{stem}.tf",
                     "fixture_sha256": digest(fixture), "replay_path": path,
                     "pinned_positive_lines": positives, "pinned_clean_lines": clean,
                     "exact_unconditional": baseline, "exact_scoped": scoped})
    for family, modules in (("current", MODERN), ("historical", HISTORICAL)):
        for name, files in modules.items():
            for prefix in ("prod", "dev"):
                folder = f"{prefix}/{family}/{name}"
                write(repo, f"{folder}/variables.tf", INPUTS.encode())
                for filename, contents in files.items():
                    path = f"{folder}/{filename}"
                    data = contents.encode()
                    write(repo, path, data)
                    kinds[path] = {"pool.tf": POOL, "cluster.tf": CLUSTER}.get(filename)
                    off_lines, scoped_lines = [], []
                    for number, line in enumerate(contents.splitlines(), 1):
                        _, _, tag = line.rpartition(" # ")
                        if tag == "both":
                            off_lines.append(number)
                            scoped_lines.append(number)
                        if tag == "scoped" or (tag == "no-default-current" and not no_default_fixed):
                            scoped_lines.append(number)
                    if off_lines:
                        unconditional.setdefault(METADATA, {})[path] = off_lines
                    if scoped_lines and prefix == "prod":
                        on.setdefault(OPERATIONS, {})[path] = scoped_lines
                    if prefix == "prod":
                        controls[path] = {"sha256": digest(data), "resource_kind": kinds[path],
                                          "exact_unconditional": off_lines, "exact_scoped": scoped_lines}
    return pins, controls, unconditional, on, kinds


def configure(repo, scopes):
    content = {"artifactChecks": {"terraformPolicies": {"gcpGkeOperations": scopes}}}
    write(repo, ".autoreview/config.yaml", json.dumps(content).encode() + b"\n")


def run(cli, repo, output, base, label, selector):
    head = commit(repo, label)
    path = output / "report.json"
    path.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(output / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selector:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = selector
    execution = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", path], cwd=repo, env=env, capture_output=True, timeout=50,
    )
    assert path.is_file(), execution.stderr.decode()
    assert execution.returncode == 0, execution.stderr.decode()
    report = json.loads(path.read_bytes())
    assert report["target"]["commits"] == {"base": base, "head": head}
    findings = {}
    for finding in report["findings"]:
        location = finding["location"]
        native = finding["source"].get("ruleId", "unknown")
        findings.setdefault(native, {}).setdefault(location["path"], []).append(location["range"]["startLine"])
    return {"label": label, "exact_selector": selector, "fixture_head": head, "fixture_base": base,
            "analysis_coverage": report.get("analysisCoverage", []),
            "native_hits": {rule: {path: sorted(lines) for path, lines in paths.items()}
                            for rule, paths in findings.items()}}


def compare(case, expected):
    actual = {native: case["native_hits"][native] for native in IDENTITY_IDS if native in case["native_hits"]}
    assert actual == expected, (case["label"], actual, expected)
    assert not case["analysis_coverage"], case


def replay(cli, repo, output, base, unconditional, on, kinds):
    paths = ["prod/current/**", "prod/historical/**"]
    paths.extend(f"pinned/{Path(row[0]).name}/**" for row in RAW if not row[0].endswith("legacy-auth-enabled"))
    scope = {"paths": paths, "resourceTypes": [CLUSTER, POOL], "checks": ["metadataServer"]}
    no_default_dirs = [f"prod/current/{case}/" for case in (
        "modern-standard-zero-default-count", "modern-standard-omitted-default-count",
        "retained-standard-computed-initial-count", "modern-standard-positive-default-count",
        "modern-standard-later-release",
    )]
    no_default_scope = {"paths": [path + "**" for path in no_default_dirs],
                        "resourceTypes": [CLUSTER], "checks": ["secureBoot"]}
    no_default_hits = {path: lines for path, lines in on[OPERATIONS].items()
                       if any(path.startswith(prefix) for prefix in no_default_dirs)}
    secure_boot = unconditional | ({OPERATIONS: no_default_hits} if no_default_hits else {})
    cases = []
    for label, scopes, selector, expected in (
        ("all native IDs, policy off", [], None, unconditional),
        ("exact Compute metadata exposure, policy off", [], METADATA, unconditional),
        ("exact operations policy, selected cluster and pool", [scope], OPERATIONS, unconditional | on),
        ("exact operations policy, inferred kinds", [{k: v for k, v in scope.items() if k != "resourceTypes"}],
         OPERATIONS, unconditional | on),
        ("exact operations policy, excluded path", [{**scope, "paths": ["excluded/**"]}], OPERATIONS, unconditional),
        ("exact operations policy, excluded kind", [{**scope, "resourceTypes": ["google_project"]}],
         OPERATIONS, unconditional),
        ("exact operations policy, pool kind only", [{**scope, "resourceTypes": [POOL]}], OPERATIONS,
         unconditional | {OPERATIONS: {path: lines for path, lines in on[OPERATIONS].items() if kinds[path] == POOL}}),
        ("exact Secure Boot policy, default-pool applicability", [no_default_scope], OPERATIONS, secure_boot),
    ):
        configure(repo, scopes)
        case = run(cli, repo, output, base, label, selector)
        compare(case, expected)
        cases.append(case)
    return cases


def unchanged_cluster(cli, output, *, configured):
    option = "enabled" if configured else "undeclared"
    repo = output / f"unchanged-cluster-{option}"
    repo.mkdir()
    git(repo, "init", "-q")
    kind = "pool-omission-bound-inherits-wif" if configured else "pool-omission-bound-no-wif"
    files = MODERN[kind]
    write(repo, "cluster.tf", files["cluster.tf"].encode())
    configure(repo, [{"paths": ["pool.tf"], "resourceTypes": [POOL], "checks": ["metadataServer"]}])
    base = commit(repo, f"Unchanged cluster has Workload Identity {option}")
    write(repo, "pool.tf", files["pool.tf"].encode())
    case = run(cli, repo, output, base, f"Pool omission with unchanged cluster, WIF {option}", OPERATIONS)
    compare(case, {})
    return case


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("upstream", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("checkout", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--candidate", metavar="COMMIT")
    parser.add_argument("--no-default-fixed", action="store_true")
    args = parser.parse_args()
    if args.no_default_fixed and not args.candidate:
        parser.error("--no-default-fixed requires --candidate")
    assert git(args.checkout, "rev-parse", "HEAD").decode().strip() == SOURCE
    sha = digest(args.cli.read_bytes())
    if not args.candidate:
        assert sha == CLI_SHA
    with tempfile.TemporaryDirectory(prefix="autoreview-gke-metadata-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        pins, controls, unconditional, on, kinds = stage(repo, args.upstream, no_default_fixed=args.no_default_fixed)
        cases = replay(args.cli, repo, output, base, unconditional, on, kinds)
        cases.extend(unchanged_cluster(args.cli, output, configured=value) for value in (True, False))
    receipt = {"semgrep_pin": PIN, "source_checkpoint": SOURCE, "cli_commit": args.candidate or SOURCE,
               "cli_sha256": sha, "pinned_fixtures": pins, "control_fixtures": controls, "cases": cases}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()
