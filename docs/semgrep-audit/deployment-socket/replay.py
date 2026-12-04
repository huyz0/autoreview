"""Replay Docker socket deployment declarations with the published static CLI."""

from argparse import ArgumentParser
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CHECKPOINT = "e9f442180a58e6a2d016c138aa1f057f3240bb2f"
ARCHIVE_SHA = "8fe0a5730e45eb12fcc421e8b260cc801b003a16584349984473c89980050ea1"
KUBE = "kubernetes-host-docker-socket"
COMPOSE = "docker-compose-host-docker-socket"
READONLY = "kubernetes-read-only-root-filesystem-policy"
CALIBRATION = "dockerfile-base-image-latest-tag"
COMPOSE_RAW = "pinned/compose/compose.yaml"
COMPOSE_RAW_LINES = {14, 19, 26, 33, 38, 45, 52, 57, 64, 71, 76, 83, 246, 256, 261, 266}
KUBE_ADAPTED = "pinned/kube/typed-socket.yaml"
POLICY_PATH = "controls/policy-on/workload.yaml"
PINS = {
    "exposing-docker-socket-hostpath": (
        "yaml/kubernetes/security/exposing-docker-socket-hostpath",
        ".test.yaml", "pinned/kube/original.yaml",
    ),
    "exposing-docker-socket-volume": (
        "yaml/docker-compose/security/exposing-docker-socket-volume",
        ".test.yaml", COMPOSE_RAW,
    ),
    "dockerfile-dockerd-socket-mount": (
        "dockerfile/security/dockerd-socket-mount",
        ".dockerfile", "pinned/image/Dockerfile",
    ),
}


def git(path, *args):
    return subprocess.check_output(
        ["git", "-C", path, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def commit(path, title):
    git(path, "add", "--all")
    git(path, "commit", "--allow-empty", "-qm", title)
    return git(path, "rev-parse", "HEAD").decode().strip()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(root, path, data):
    destination = root / path
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)


def stage(root, upstream):
    pins = {}
    for rule, (stem, suffix, path) in PINS.items():
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        assert re.search(rb"\bid:\s*" + rule.encode() + rb"\s", definition)
        raw = git(upstream, "show", f"{PIN}:{stem}{suffix}")
        write(root, path, raw)
        markers = {kind: [i for i, line in enumerate(raw.decode().splitlines(), 2)
                          if line.strip() == f"# {kind}: {rule}"] for kind in ("ruleid", "ok")}
        pins[rule] = {"upstream_path": stem + ".yaml", "raw_fixture_path": stem + suffix,
                      "replay_path": path, "definition_sha256": sha(definition),
                      "raw_fixture_sha256": sha(raw), "markers": markers}
        if path == "pinned/kube/original.yaml":
            assert markers == {"ruleid": [15], "ok": []}
            assert raw.count(b"type: File") == 1
            typed = raw.replace(b"type: File", b"type: Socket")
            write(root, KUBE_ADAPTED, typed)
            pins[rule]["type_only_derivative"] = {"path": KUBE_ADAPTED, "sha256": sha(typed), "changed_line": 16}

    authored, expected, candidate = {}, set(), {}
    controls = Path(__file__).with_name("controls")
    for file in sorted(controls.rglob("*")):
        if file.is_file():
            path = f"controls/{file.relative_to(controls).as_posix()}"
            data = file.read_bytes()
            write(root, path, data)
            expected_here, projected, related = [], {}, {}
            for line, text in enumerate(data.decode().splitlines(), 1):
                if marker := re.search(r"# audit: ([a-z0-9-]+)$", text):
                    rule = marker[1]
                    expected_here.append((rule, line + 1))
                    expected.add((rule, path, line + 1))
                if marker := re.search(r"# candidate: ([a-z-]+)$", text):
                    projected[marker[1]] = line + 1
                if marker := re.search(r"# candidate-related: ([a-z-]+)$", text):
                    related.setdefault(marker[1], []).append(line)
            assert set(projected) == set(related)
            for label, line in projected.items():
                candidate[(KUBE, path, line)] = {(path, site) for site in related[label]}
            authored[path] = {"sha256": sha(data), "expected_here": expected_here}
    excluded = "controls/policy-off/workload.yaml"
    same_input = (root / POLICY_PATH).read_bytes()
    write(root, excluded, same_input)
    authored[excluded] = {"sha256": sha(same_input), "identical_to": POLICY_PATH}
    return pins, authored, expected, candidate


def scan(cli, temp, root, base, enabled):
    config = {"artifactChecks": {"kubernetesReadOnlyRootFilesystem": [POLICY_PATH] if enabled else []}}
    write(root, ".autoreview/config.yaml", json.dumps(config).encode() + b"\n")
    head = commit(root, "Select read-only-root policy" if enabled else "No selected policy")
    report_path = temp / "report.json"
    report_path.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(temp / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    selectors = [KUBE, COMPOSE, READONLY, CALIBRATION] if enabled else None
    if selectors:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = ",".join(selectors)
    proc = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report_path],
        cwd=root, env=env, capture_output=True, timeout=24,
    )
    assert report_path.is_file() and proc.returncode in (0, 1), proc.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"]["head"] == head
    findings = []
    for finding in report["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in (KUBE, COMPOSE, READONLY, CALIBRATION):
            loc = finding["location"]
            related = [(item["path"], item["range"]["startLine"])
                       for item in finding.get("relatedLocations", [])]
            findings.append({"rule": rule, "path": loc["path"], "line": loc["range"]["startLine"],
                             "related": related})
    return {"policy_enabled": enabled, "fixture_head": head, "selectors": selectors,
            "coverage_issues": report.get("analysisCoverage", []), "findings": findings}


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--candidate-sha")
    parser.add_argument("--candidate-commit")
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    with cli.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    assert digest == (args.candidate_sha or ARCHIVE_SHA)
    if args.candidate_commit:
        assert args.candidate_sha and re.fullmatch(r"[0-9a-f]{40}", args.candidate_commit)
    os.environ.update(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="maintenance.auto",
                      GIT_CONFIG_VALUE_0="false", GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    with tempfile.TemporaryDirectory(prefix="deployment-socket-audit-") as directory:
        temp = Path(directory)
        root = temp / "fixture"
        root.mkdir()
        git(root, "init", "-q")
        base = commit(root, "Initial empty fixture")
        pins, authored, expected, candidate = stage(root, args.upstream)
        cases = [scan(cli, temp, root, base, enabled) for enabled in (False, True)]
    args.receipt.write_text(json.dumps({
        "source_checkpoint": CHECKPOINT, "cli_sha256": digest, "semgrep_pin": PIN,
        "candidate_commit": args.candidate_commit,
        "candidate_mode": bool(args.candidate_sha),
        "candidate_anchors": [(site, sorted(related)) for site, related in sorted(candidate.items())],
        "pins": pins, "controls": authored, "cases": cases,
    }, indent=2) + "\n")
    expected |= {(KUBE, KUBE_ADAPTED, 10), (CALIBRATION, "pinned/image/Dockerfile", 1)}
    expected |= {(COMPOSE, COMPOSE_RAW, line) for line in COMPOSE_RAW_LINES}
    if args.candidate_sha:
        expected |= candidate.keys()
    for case in cases:
        sites = {(hit["rule"], hit["path"], hit["line"]): hit for hit in case["findings"]}
        applicable = {site for site in expected if site[0] != READONLY or case["policy_enabled"]}
        assert sites.keys() == applicable, (sorted(sites), sorted(applicable))
        adapted = next(hit for hit in case["findings"] if hit["path"] == KUBE_ADAPTED)
        assert {(KUBE_ADAPTED, line) for line in (11, 13, 16, 17)} <= set(map(tuple, adapted["related"])), adapted
        if args.candidate_sha:
            for site, support in candidate.items():
                assert support <= set(map(tuple, sites[site]["related"])), (site, support, sites[site])
        assert not case["coverage_issues"], case["coverage_issues"]


if __name__ == "__main__":
    main()
