"""Reproduce the Go permission, error, condition, and loop audit at e74c388f."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import CONTROLS, LOCAL_POLICY, SUPPORT


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
BASELINE = "e74c388fd1a334bb4be7911f298009635ac1d2d9"
CLI_SHA256 = "1ede733adc76b6428b531ff33f13b06edf89b4e23f27faf4906e25587278f583"
LOOPS = ("loopvar-address-pre-1.22", "loopvar-capture-pre-1.22", "go-stored-loop-closure-captures-reused-variable")
ERROR = "go-project-error-result-unobserved"
POLICY = "fixture-go-private-report-mode"
NATIVE_POLICY = "go-private-path-permissions"
UPSTREAM = {
    "incorrect-default-permission": ("go/lang/correctness/permissions/file_permission", ()),
    "exported_loop_pointer": ("go/lang/correctness/looppointer", LOOPS),
    "eqeq-is-bad": ("go/lang/correctness/useless-eqeq", ("go-no-self-comparison",)),
    "useless-if-conditional": ("go/lang/maintainability/useless-ifelse", ("go-redundant-else-if-condition",)),
    "useless-if-body": ("go/lang/maintainability/useless-ifelse", ("go-identical-if-branches",)),
}
EXACT = sorted({ERROR, POLICY, NATIVE_POLICY, *[native for _, ids in UPSTREAM.values() for native in ids]})
CANDIDATE_ONLY = {"mode/constants.go", "mode/platform_windows.go", "outside_scope/check.go"}
BOUNDARY_PATH = "mode/changed.go"
BOUNDARY_BEFORE = '''package checks

import "os"

func ChangedDestination() error {
    return os.Chmod(
        "/srv/public/destination.bin",
        0o644,
    )
}

func ChangedFlags() error {
    file, err := os.OpenFile(
        "/srv/private/creation-flag.bin",
        os.O_WRONLY,
        0o644,
    )
    if err != nil {
        return err
    }
    return file.Close()
}

func ChangedMode() error {
    return os.Chmod(
        "/srv/private/changed-mode.bin",
        0o600,
    )
}
'''


def git(root, *args):
    return subprocess.run(["git", "-C", root, "-c", "user.name=Fixture Replay", "-c",
                           "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
                          check=True, capture_output=True).stdout


def put(root, path, source):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source.encode() if isinstance(source, str) else source)


def commit(repo, name):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", name)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def pinned_fixtures(repo, upstream):
    inventory = {}
    for rule, (stem, mapping) in UPSTREAM.items():
        spec = git(upstream, "show", f"{PIN}:{stem}.yaml")
        assert re.search(rf"^\s*- id: {re.escape(rule)}\s*$", spec.decode(), re.MULTILINE)
        suffixes = (".go", ".fixed.go") if rule == "incorrect-default-permission" else (".go",)
        fixtures = []
        for suffix in suffixes:
            source = git(upstream, "show", f"{PIN}:{stem}{suffix}")
            path = f"pinned/{Path(stem).name}/{Path(stem).name}{suffix}"
            put(repo, path, source)
            markers = {"ruleid": [], "ok": []}
            for i, row in enumerate(source.decode().splitlines(), 1):
                match = re.fullmatch(rf"\s*//\s*(ruleid|ok):\s*{re.escape(rule)}\s*", row)
                if match:
                    markers[match[1]].append(i + 1)
            fixtures.append({"path": path, "sha256": hashlib.sha256(source).hexdigest(), "markers": markers})
        inventory[rule] = {"upstream_path": f"{stem}.yaml", "native_ids": mapping,
                           "definition_sha256": hashlib.sha256(spec).hexdigest(), "fixtures": fixtures}
    return inventory


def observe(cli, repo, output, base, head, typed, *, changed_lines=False):
    report = output / "report.json"
    report.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(output / "cache"),
               AUTOREVIEW_FIXTURE_RULE_IDS=",".join(EXACT))
    for variable in ("AUTOREVIEW_GO_ERROR_PROBE", "AUTOREVIEW_GO_BINARY"):
        env.pop(variable, None)
    if typed:
        env["AUTOREVIEW_GO_ERROR_PROBE"] = env["AUTOREVIEW_TEST_GO_PROBE"]
        env["AUTOREVIEW_GO_BINARY"] = env["AUTOREVIEW_TEST_GO_BINARY"]
    command = [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
               "--static-only", "--report-json", report]
    if changed_lines:
        command.append("--changed-lines")
    run = subprocess.run(command, cwd=repo, capture_output=True, env=env)
    assert report.is_file(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == 0 or (run.returncode == 1 and coverage), run.stderr.decode()
    findings = []
    for finding in data["findings"]:
        location = finding["location"]
        findings.append([finding["source"].get("ruleId") or "", location["path"],
                         location["range"]["startLine"], finding["message"]])
    related = {finding["location"]["range"]["startLine"]: sorted(
        site["range"]["startLine"] for site in finding.get("relatedLocations") or []
        if site["path"] == BOUNDARY_PATH)
        for finding in data["findings"] if finding["source"].get("ruleId") == NATIVE_POLICY
        and finding["location"]["path"] == BOUNDARY_PATH}
    return {"base": base, "head": head, "related_boundary_lines": related,
            "exact_findings": sorted(finding for finding in findings if finding[0] in EXACT),
            "comparison_findings": sorted(f for f in findings if f[0] in {"go-discarded-atoi-error", "errcheck",
                                                                         "go-identical-conditional-values"}),
            "other_findings": dict(Counter(f[0] for f in findings if f[0] not in EXACT)),
            "coverage": coverage}


def replay(cli, upstream, output):
    raw_repo = output / "raw"
    raw_repo.mkdir()
    git(raw_repo, "init", "-q")
    raw_base = commit(raw_repo, "Empty pinned fixture repository")
    inventory = pinned_fixtures(raw_repo, upstream)
    raw_head = commit(raw_repo, "Unchanged pinned Go fixtures")
    runs = {"pinned": observe(cli, raw_repo, output, raw_base, raw_head, False)}

    control_repo = output / "controls"
    control_repo.mkdir()
    git(control_repo, "init", "-q")
    put(control_repo, "go.mod", "module fixture.test/go-mode\n\ngo 1.21\n")
    put(control_repo, "localmode/support.go", SUPPORT)
    old_base = commit(control_repo, "Legacy module and original project-owned helper")
    stock = {path: source for path, source in CONTROLS.items() if path not in CANDIDATE_ONLY}
    for path, source in stock.items():
        put(control_repo, path, source)
    subprocess.run(["gofmt", "-e", *stock], check=True, cwd=control_repo, stdout=subprocess.DEVNULL)
    old_head = commit(control_repo, "Isolated standard and local correctness controls")
    runs["go121_stock"] = observe(cli, control_repo, output, old_base, old_head, False)
    put(control_repo, "go.mod", "module fixture.test/go-mode\n\ngo 1.23\n")
    new_head = commit(control_repo, "Modern range lifetime")
    runs["go123_stock"] = observe(cli, control_repo, output, old_base, new_head, False)
    runs["go123_typed"] = observe(cli, control_repo, output, old_base, new_head, True)
    put(control_repo, ".autoreview/rules/promoted/private-mode.yaml", LOCAL_POLICY)
    policy_head = commit(control_repo, "Local fixture-only permission policy")
    runs["go123_typed_local_policy"] = observe(cli, control_repo, output, old_base, policy_head, True)
    return inventory, runs


def policy(paths, destinations):
    return ("artifactChecks:\n  goPrivatePathPermissions:\n"
            f"    - paths: {json.dumps(paths)}\n      destinations: {json.dumps(destinations)}\n")


def native_candidate(cli, upstream, output):
    raw_repo = output / "raw"
    raw_repo.mkdir()
    git(raw_repo, "init", "-q")
    raw_base = commit(raw_repo, "Empty pinned fixture repository")
    inventory = pinned_fixtures(raw_repo, upstream)
    raw_head = commit(raw_repo, "Unchanged pinned Go fixtures")
    runs = {"pinned_off": observe(cli, raw_repo, output, raw_base, raw_head, False)}
    put(raw_repo, ".autoreview/config.yaml", policy(["pinned/file_permission/*.go"], ["/tmp/**"]))
    raw_policy_head = commit(raw_repo, "Scope the native policy to the pinned permission fixture")
    runs["pinned_on"] = observe(cli, raw_repo, output, raw_base, raw_policy_head, False)

    control_repo = output / "controls"
    control_repo.mkdir()
    git(control_repo, "init", "-q")
    put(control_repo, "go.mod", "module fixture.test/go-mode\n\ngo 1.23\n")
    put(control_repo, "localmode/support.go", SUPPORT)
    control_base = commit(control_repo, "Fixture module and original local helper")
    controls = {path: source for path, source in CONTROLS.items() if path.startswith(("mode/", "outside_scope/"))}
    for path, source in controls.items():
        put(control_repo, path, source)
    subprocess.run(["gofmt", "-e", *controls], check=True, cwd=control_repo, stdout=subprocess.DEVNULL)
    control_head = commit(control_repo, "Permission, package constants, and scoping controls")
    runs["controls_off"] = observe(cli, control_repo, output, control_base, control_head, False)
    put(control_repo, ".autoreview/config.yaml", policy(["mode/*.go"], ["private", "private/**"]))
    control_policy_head = commit(control_repo, "Enable scoped native permission policy")
    runs["controls_on"] = observe(cli, control_repo, output, control_base, control_policy_head, False)
    expected = {"pinned_off": [], "controls_off": [],
                "pinned_on": [("pinned/file_permission/file_permission.go", i) for i in (14, 30, 37, 53, 69)],
                "controls_on": [("mode/check.go", i) for i in (8, 14, 20, 29, 32)]
                + [("mode/constants.go", i) for i in (9, 12)]}
    differences = {}
    for label, report in runs.items():
        observed = [(path, line) for rule, path, line, _ in report["exact_findings"] if rule == NATIVE_POLICY]
        if observed != expected[label]:
            differences[label] = {"expected": expected[label], "observed": observed}
    assert not differences, differences
    return inventory, runs


def verify_changed_provenance(cli, output):
    repo = output / "boundary"
    repo.mkdir()
    git(repo, "init", "-q")
    put(repo, "go.mod", "module fixture.test/go-mode\n\ngo 1.23\n")
    put(repo, ".autoreview/config.yaml", policy(["mode/*.go"], ["/srv/private/**"]))
    put(repo, BOUNDARY_PATH, BOUNDARY_BEFORE)
    base = commit(repo, "Existing mode calls with clean path, flags, and mode")
    source = BOUNDARY_BEFORE.replace("/srv/public/", "/srv/private/")
    source = source.replace("os.O_WRONLY,", "os.O_WRONLY|os.O_CREATE,").replace("0o600,", "0o644,")
    put(repo, BOUNDARY_PATH, source)
    head = commit(repo, "Change the path, create flag and mode separately")
    report = observe(cli, repo, output, base, head, True, changed_lines=True)
    assert [(path, line) for rule, path, line, _ in report["exact_findings"]
            if rule == NATIVE_POLICY] == [(BOUNDARY_PATH, line) for line in (8, 16, 27)], report
    assert report["related_boundary_lines"] == {8: [7], 16: [14, 15], 27: [26]}, report
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--compare-baseline", type=Path)
    parser.add_argument("--native-candidate", action="store_true")
    parser.add_argument("--detector-commit", default=BASELINE)
    parser.add_argument("--verify-changed-provenance", action="store_true")
    args = parser.parse_args()
    if args.verify_changed_provenance and not args.native_candidate:
        parser.error("--verify-changed-provenance requires --native-candidate")
    with args.cli.open("rb") as executable:
        digest = hashlib.file_digest(executable, "sha256").hexdigest()
    if args.native_candidate:
        assert args.detector_commit != BASELINE, "pass the candidate source commit"
    else:
        assert args.detector_commit == BASELINE and digest == CLI_SHA256, digest
    with tempfile.TemporaryDirectory(prefix="autoreview-go-mode-errors-") as directory:
        run = native_candidate if args.native_candidate else replay
        inventory, runs = run(args.cli.resolve(), args.upstream.resolve(), Path(directory))
        if args.verify_changed_provenance:
            runs["changed_provenance"] = verify_changed_provenance(args.cli.resolve(), Path(directory))
    if args.compare_baseline:
        previous = json.loads(args.compare_baseline.read_bytes())["runs"]
        for mode, report in runs.items():
            assert report["exact_findings"] == previous[mode]["exact_findings"], mode
            profile = lambda r: sorted((i["analyzer"], i["reason"], i.get("rule", "")) for i in r["coverage"])
            assert profile(report) == profile(previous[mode]), mode
    control_lines = {path: {line.split("//", 1)[1].strip(): i for i, line in enumerate(source.splitlines(), 1)
                            if "//" in line} for path, source in CONTROLS.items()
                     if (args.native_candidate and path.startswith(("mode/", "outside_scope/")))
                     or (not args.native_candidate and path not in CANDIDATE_ONLY)}
    print(json.dumps({"semgrep_pin": PIN, "detector_commit": args.detector_commit, "cli_sha256": digest,
                      "exact_native_and_local_ids": EXACT, "pinned": inventory,
                      "control_lines": control_lines, "runs": runs}, indent=2))


if __name__ == "__main__":
    main()
