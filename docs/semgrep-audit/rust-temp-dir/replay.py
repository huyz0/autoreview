"""Compare the pinned Rust temp_dir rule with exact native static controls."""

from argparse import ArgumentParser
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CHECKPOINT = "8fa137b4082abc79f752406b7613080dd7752e59"
ARCHIVE_SHA = "ab993a60d020d51ad5e94547796ec15070b8882eebcf27c730b4087face58335"
CANDIDATE = "rust-predictable-shared-temp-file"
PINS = {
    "temp-dir": ("rust/lang/security/temp-dir.yml", "rust/lang/security/temp-dir.rs"),
    "hardcoded-tmp-path": ("python/lang/best-practice/hardcoded-tmp-path.yaml",
                           "python/lang/best-practice/hardcoded-tmp-path.py"),
    "tempfile-insecure": ("python/lang/correctness/tempfile/mktemp.yaml",
                          "python/lang/correctness/tempfile/mktemp.py"),
    "ocamllint-tempfile": ("ocaml/lang/security/tempfile.yaml", "ocaml/lang/security/tempfile.ml"),
}
NATIVE_IDS = (
    "python-predictable-shared-temp-file", "python-tempfile-mktemp",
    "go-predictable-shared-temp-file", "ocaml-temporary-file-reopened-by-name",
    "rust-wall-clock-elapsed-unwrap",
)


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
    (root / "pinned").mkdir()
    pins = {}
    for identifier, (definition, fixture) in PINS.items():
        rule = git(upstream, "show", f"{PIN}:{definition}")
        assert re.search(rb"\bid:\s*" + identifier.encode() + rb"\s", rule)
        data = git(upstream, "show", f"{PIN}:{fixture}")
        path = f"pinned/{Path(fixture).name}"
        (root / path).write_bytes(data)
        pins[identifier] = {
            "upstream_path": definition,
            "fixture_path": fixture,
            "replay_path": path,
            "definition_sha256": hashlib.sha256(rule).hexdigest(),
            "fixture_sha256": hashlib.sha256(data).hexdigest(),
            "upstream_markers": {
                kind: [line for line, text in enumerate(data.decode().splitlines(), 2)
                       if re.search(r"\b" + kind + r":\s*" + re.escape(identifier) + r"\b", text)]
                for kind in ("ruleid", "ok")
            },
        }
    assert pins["temp-dir"]["upstream_markers"] == {"ruleid": [4], "ok": []}
    (root / "controls").mkdir()
    controls, native, candidate = {}, set(), {}
    for file in sorted(Path(__file__).with_name("controls").iterdir()):
        data = file.read_bytes()
        path = f"controls/{file.name}"
        (root / path).write_bytes(data)
        markers, origins = [], {}
        for line, text in enumerate(data.decode().splitlines(), 1):
            if match := re.search(r"audit: (native|positive|clean|unresolved|adjacent) ([a-z0-9-]+)", text):
                kind, label = match.groups()
                markers.append({"kind": kind, "label": label, "line": line + 1})
                if kind == "native":
                    native.add((label, path, line + 1))
            if match := re.search(r"audit: origin ([a-z0-9-]+)", text):
                origins[match[1]] = line
        for marker in markers:
            if marker["kind"] == "positive":
                candidate[(CANDIDATE, path, marker["line"])] = (path, origins[marker["label"]])
        controls[path] = {"sha256": hashlib.sha256(data).hexdigest(), "markers": markers, "origins": origins}
    return pins, controls, native, candidate


def scan(cli, temp, root, base, head, selector, expected_controls, expected_candidate):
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
    findings, rust_temp = [], {}
    for finding in report["findings"]:
        row = (finding["source"].get("ruleId"), finding["location"]["path"],
               finding["location"]["range"]["startLine"])
        findings.append(row)
        if row[0] in {CANDIDATE, "temp-dir"}:
            related = finding.get("relatedLocations", [])
            assert row not in rust_temp and len(related) == 1, finding
            rust_temp[row] = (related[0]["path"], related[0]["range"]["startLine"])
    native_controls = {row for row in findings if row[0] in NATIVE_IDS and row[1].startswith("controls/")}
    assert native_controls == expected_controls, (selector, native_controls, expected_controls)
    assert rust_temp == expected_candidate, (selector, rust_temp, expected_candidate)
    return {"selector": selector, "base": base, "head": head, "exit": proc.returncode,
            "candidate_hits": sorted(rust_temp.items()), "findings": findings,
            "coverage_issues": report.get("coverageIssues", report.get("coverage_issues", []))}


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--candidate-sha")
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    with cli.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    assert digest == (args.candidate_sha or ARCHIVE_SHA)
    os.environ.update(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="maintenance.auto",
                      GIT_CONFIG_VALUE_0="false", GIT_CONFIG_KEY_1="gc.auto", GIT_CONFIG_VALUE_1="0")
    assert git(args.upstream, "rev-parse", PIN).decode().strip() == PIN
    with tempfile.TemporaryDirectory(prefix="rust-temp-dir-replay-") as directory:
        temp = Path(directory)
        root = temp / "fixture"
        root.mkdir()
        git(root, "init", "-q")
        base = commit(root, "Initial empty fixture")
        pins, controls, native, candidate = stage(root, args.upstream)
        head = commit(root, "Stage temp-dir and independent calibration cases")
        cases = [
            scan(cli, temp, root, base, head, selector, native, candidate if args.candidate_sha else {})
            for selector in (None, ["temp-dir", CANDIDATE, *NATIVE_IDS])
        ]
    args.receipt.write_text(json.dumps({
        "source_checkpoint": CHECKPOINT,
        "cli_sha256": digest,
        "semgrep_pin": PIN,
        "candidate_mode": bool(args.candidate_sha),
        "pins": pins,
        "controls": controls,
        "cases": cases,
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
