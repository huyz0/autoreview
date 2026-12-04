"""Compare C memory lifetime pins with the exact published static detectors."""

from argparse import ArgumentParser
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CHECKPOINT = "734771a886cc141dc84ccac5d4f0ee25d8a58fad"
ARCHIVE_SHA = "20d66ef59d95c131200976986149938207db5389d39d69b4114673f6fde78552"
DOUBLE_FREE = "c-local-pointer-double-free"
USE_AFTER_FREE = "c-local-pointer-use-after-free"
PINS = {
    "double-free": (DOUBLE_FREE, [7], [16, 25], [7]),
    "function-use-after-free": (USE_AFTER_FREE, [19, 21, 23, 25, 35, 37, 39], [50, 64], []),
    "use-after-free": (USE_AFTER_FREE, [16, 36, 61, 106, 134, 164, 185],
                       [27, 47, 78, 116, 118, 132, 136, 151, 153, 155, 174], [16, 36, 61, 164]),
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


def stage(root, upstream, candidate_mode, multiple_arguments, allocation_guard):
    (root / "pinned").mkdir()
    (root / "controls").mkdir()
    pins, controls, expected_raw, expected_control = {}, {}, set(), {}
    for identifier, (native, positives, clean, found) in PINS.items():
        origin = f"c/lang/security/{identifier}"
        rule = git(upstream, "show", f"{PIN}:{origin}.yaml")
        assert re.search(rb"\bid:\s*" + identifier.encode() + rb"\s", rule)
        data = git(upstream, "show", f"{PIN}:{origin}.c")
        path = f"pinned/{identifier}.c"
        (root / path).write_bytes(data)
        lines = data.decode().splitlines()
        annotations = {key: [i for i, line in enumerate(lines, 2)
                             if line.strip() == f"// {key}: {identifier}"] for key in ("ruleid", "ok")}
        assert annotations == {"ruleid": positives, "ok": clean}, annotations
        pins[identifier] = {"upstream_path": f"{origin}.yaml", "fixture_path": f"{origin}.c",
                            "mapped_native_id": native, "replay_path": path,
                            "definition_sha256": hashlib.sha256(rule).hexdigest(),
                            "fixture_sha256": hashlib.sha256(data).hexdigest(),
                            "upstream_markers": annotations, "expected_exact_hits": found}
        expected_raw.update((native, path, line) for line in found)
    for file in sorted(Path(__file__).with_name("controls").glob("*.c")):
        data = file.read_bytes()
        path = f"controls/{file.name}"
        (root / path).write_bytes(data)
        markers, origins = [], {}
        for line, text in enumerate(data.decode().splitlines(), 1):
            if marker := re.search(r"audit: (native|gap|clean|nonapplicable|unresolved) ([a-z-]+) ([a-z-]+)", text):
                kind, native, label = marker.groups()
                assert native in (DOUBLE_FREE, USE_AFTER_FREE)
                markers.append({"kind": kind, "native_id": native, "label": label, "line": line + 1})
            if origin := re.search(r"audit: origin ([a-z-]+)", text):
                origins[origin[1]] = line
        for marker in markers:
            if (marker["kind"] == "native"
                or candidate_mode and marker["label"] == "separated-releases"
                or multiple_arguments and marker["label"] == "nonfirst-argument"
                or allocation_guard and marker["label"] in ("guarded-allocation", "null-guard-release")):
                expected_control[(marker["native_id"], path, marker["line"])] = (path, origins[marker["label"]])
        controls[path] = {"sha256": hashlib.sha256(data).hexdigest(), "markers": markers, "origins": origins}
    return pins, controls, expected_raw, expected_control


def scan(cli, temp, root, base, head, selector, expected_raw, expected_control):
    json_path = temp / "findings.json"
    json_path.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(temp / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selector:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = ",".join(selector)
    proc = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", json_path],
        cwd=root, capture_output=True, timeout=25, env=env,
    )
    assert json_path.is_file() and proc.returncode in (0, 1), proc.stderr.decode()
    report = json.loads(json_path.read_bytes())
    assert report["target"]["commits"] == {"base": base, "head": head}
    findings, relevant = [], {}
    for finding in report["findings"]:
        row = (finding["source"].get("ruleId"), finding["location"]["path"],
               finding["location"]["range"]["startLine"])
        findings.append(row)
        if row[0] in (DOUBLE_FREE, USE_AFTER_FREE):
            related = finding.get("relatedLocations", [])
            assert row not in relevant and len(related) == 1, finding
            relevant[row] = (related[0]["path"], related[0]["range"]["startLine"])
    raw = {key for key in relevant if key[1].startswith("pinned/")}
    controls = {key: evidence for key, evidence in relevant.items() if key[1].startswith("controls/")}
    assert raw == expected_raw, (selector, raw, expected_raw)
    assert controls == expected_control, (selector, controls, expected_control)
    coverage = report.get("analysisCoverage", [])
    assert not coverage, coverage
    return {"selector": selector, "base": base, "head": head, "exit": proc.returncode,
            "lifetime_hits": sorted(relevant.items()), "findings": findings, "coverage_issues": coverage}


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--candidate-sha")
    parser.add_argument("--candidate-commit")
    parser.add_argument("--candidate-multiple-arguments", action="store_true")
    parser.add_argument("--candidate-allocation-guard", action="store_true")
    args = parser.parse_args()
    if (args.candidate_commit or args.candidate_multiple_arguments or args.candidate_allocation_guard) and not args.candidate_sha:
        parser.error("candidate replay requires --candidate-sha")
    cli = args.cli.resolve(strict=True)
    with cli.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    assert digest == (args.candidate_sha or ARCHIVE_SHA)
    os.environ.update(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="maintenance.auto",
                      GIT_CONFIG_VALUE_0="false", GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    with tempfile.TemporaryDirectory(prefix="c-memory-lifetime-audit-") as directory:
        temp = Path(directory)
        root = temp / "fixture"
        root.mkdir()
        git(root, "init", "-q")
        base = commit(root, "Initial empty fixture")
        pins, controls, raw, contextual = stage(
            root, args.upstream, bool(args.candidate_sha), args.candidate_multiple_arguments,
            args.candidate_allocation_guard,
        )
        head = commit(root, "Stage C memory lifetime fixtures")
        cases = [
            scan(cli, temp, root, base, head, selector, raw, contextual)
            for selector in (None, [DOUBLE_FREE, USE_AFTER_FREE])
        ]
    args.receipt.write_text(json.dumps({
        "source_checkpoint": args.candidate_commit or CHECKPOINT,
        "cli_sha256": digest, "semgrep_pin": PIN,
        "candidate_mode": bool(args.candidate_sha),
        "pins": pins, "controls": controls, "cases": cases,
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
