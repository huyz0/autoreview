"""Replay the exact C random-device and terminal secret-wipe fixture packet."""

from argparse import ArgumentParser
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CHECKPOINT = "5f7c4278ce1db30b60b6dcec833c62232ae43983"
EXACT_CLI_SHA = "ccec23c568124c82f9e99b1f54f33705fd87182dfc3ff72e81919de4ca95a33d"
CALIBRATION = "c-string-literal-address-comparison"
CALIBRATION_PATH = "controls/calibration.c"
RANDOM_READ = "c-unchecked-random-device-read"
CANDIDATES = (
    RANDOM_READ,
    "c-random-device-handle-leak",
    "c-sensitive-buffer-insecure-erasure",
)
RAW = {
    "random-fd-exhaustion": {"random-fd-exhaustion.c": ([13, 41], [26, 54])},
    "insecure-use-memset": {
        "insecure-use-memset.c": ([5, 7], [15, 17]),
        "insecure-use-memset.fixed.c": ([5, 7], [15, 17]),
    },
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


def stage(root, upstream):
    for directory in ("pinned", "controls"):
        (root / directory).mkdir()
    pins = []
    for identifier, fixtures in RAW.items():
        definition = f"c/lang/security/{identifier}.yaml"
        rule = git(upstream, "show", f"{PIN}:{definition}")
        assert re.search(rb"\bid:\s*" + identifier.encode() + rb"\s", rule)
        report = {"upstream_path": definition, "upstream_id": identifier,
                  "definition_sha256": hashlib.sha256(rule).hexdigest(), "fixtures": []}
        for name, expected in fixtures.items():
            origin = f"c/lang/security/{name}"
            data = git(upstream, "show", f"{PIN}:{origin}")
            positives, clean = ([i for i, line in enumerate(data.decode().splitlines(), 2)
                                 if line.strip() == f"// {marker}: {identifier}"]
                                for marker in ("ruleid", "ok"))
            assert (positives, clean) == expected
            replay_path = f"pinned/{name}"
            (root / replay_path).write_bytes(data)
            report["fixtures"].append({
                "upstream_fixture": origin,
                "replay_path": replay_path,
                "sha256": hashlib.sha256(data).hexdigest(),
                "pinned_ruleid_marker_lines": positives,
                "pinned_ok_marker_lines": clean,
                "positive_markers_retained_in_fixed_file": name.endswith(".fixed.c"),
            })
        pins.append(report)
    controls = {}
    pattern = r"// audit: (positive|clean) ([a-z0-9-]+) ([a-z0-9-]+)$"
    for file in sorted(Path(__file__).with_name("controls").glob("*.c")):
        data = file.read_bytes()
        path = f"controls/{file.name}"
        (root / path).write_bytes(data)
        anchors, origins = [], {}
        lines = data.decode().splitlines()
        for index, text in enumerate(lines, 1):
            if not text.strip().startswith("// audit:"):
                continue
            line = next(i for i in range(index + 1, len(lines) + 1)
                        if not lines[i - 1].strip().startswith("// audit:"))
            if marker := re.search(pattern, text):
                verdict, rule, label = marker.groups()
                assert rule in CANDIDATES
                anchors.append({"line": line, "expectation": verdict, "candidate_native_id": rule, "control": label})
            elif origin := re.search(r"// audit: origin ([a-z0-9-]+)$", text):
                origins[origin[1]] = line
        controls[path] = {"sha256": hashlib.sha256(data).hexdigest(), "anchors": anchors, "origins": origins}
    (root / CALIBRATION_PATH).write_text(
        'int literal_address(const char *value) {\n    return value == "fixture";\n}\n')
    return pins, controls


def expected_candidate_hits(controls):
    expected = {
        ("pinned/random-fd-exhaustion.c", 15, 13),
        ("pinned/random-fd-exhaustion.c", 43, 41),
    }
    for path, control in controls.items():
        for anchor in control["anchors"]:
            if anchor["candidate_native_id"] == RANDOM_READ and anchor["expectation"] == "positive":
                expected.add((path, anchor["line"], control["origins"][anchor["control"]]))
    return expected


def scan(cli, temp, root, base, head, selector, expected):
    json_path = temp / "static.json"
    json_path.unlink(missing_ok=True)
    env = dict(os.environ, XDG_CACHE_HOME=str(temp / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    if selector:
        env["AUTOREVIEW_FIXTURE_RULE_IDS"] = ",".join(selector)
    proc = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", json_path],
        cwd=root, capture_output=True, timeout=35, env=env,
    )
    assert json_path.is_file() and proc.returncode in (0, 1), proc.stderr.decode()
    report = json.loads(json_path.read_bytes())
    assert report["target"]["commits"] == {"base": base, "head": head}, report["target"]
    hits = [{
        "native_rule_id": item["source"].get("ruleId"),
        "path": item["location"]["path"],
        "line": item["location"]["range"]["startLine"],
        "related": [(evidence["path"], evidence["range"]["startLine"])
                    for evidence in item.get("relatedLocations", [])],
    } for item in report["findings"]]
    assert sum(item["native_rule_id"] == CALIBRATION and item["path"] == CALIBRATION_PATH
               and item["line"] == 2 for item in hits) == 1, hits
    candidate_ids = set(CANDIDATES) | set(RAW)
    exact = [item for item in hits if item["native_rule_id"] in candidate_ids]
    assert len(exact) == len(expected), (selector, exact, expected)
    actual = set()
    for finding in exact:
        assert finding["native_rule_id"] == RANDOM_READ
        path, line = finding["path"], finding["line"]
        assert len(finding["related"]) == 1
        origin_path, origin_line = finding["related"][0]
        assert origin_path == path
        actual.add((path, line, origin_line))
    assert actual == expected, (actual, expected)
    coverage = report.get("analysisCoverage", [])
    assert not coverage, coverage
    return {"exact_selector": selector, "base": base, "head": head, "exact_relevant_hits": exact,
            "all_findings": hits, "coverage_issues": coverage, "cli_exit": proc.returncode}


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--candidate-sha", help="Verify candidate-mode findings using this CLI digest.")
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    with cli.open("rb") as archive:
        cli_sha = hashlib.file_digest(archive, "sha256").hexdigest()
    assert cli_sha == (args.candidate_sha or EXACT_CLI_SHA)
    os.environ.update(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="maintenance.auto",
                      GIT_CONFIG_VALUE_0="false", GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    with tempfile.TemporaryDirectory(prefix="c-resource-wipe-") as directory:
        temp = Path(directory)
        root = temp / "fixture"
        root.mkdir()
        git(root, "init", "-q")
        base = commit(root, "Initial empty fixture")
        pins, controls = stage(root, args.upstream)
        head = commit(root, "Stage C resource and erasure inputs")
        expected = expected_candidate_hits(controls) if args.candidate_sha else set()
        cases = [
            scan(cli, temp, root, base, head, selector, expected)
            for selector in (None, [CALIBRATION, "random-fd-exhaustion", *CANDIDATES[:2]],
                             [CALIBRATION, "insecure-use-memset", CANDIDATES[2]])
        ]
    args.receipt.write_text(json.dumps({"archive_commit": CHECKPOINT if not args.candidate_sha else None,
                                       "cli_sha256": cli_sha, "candidate": bool(args.candidate_sha),
                                       "semgrep_pin": PIN, "pins": pins, "controls": controls,
                                       "cases": cases}, indent=2) + "\n")


if __name__ == "__main__":
    main()
