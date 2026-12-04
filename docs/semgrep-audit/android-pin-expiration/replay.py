"""Replay the exact Android expiration pin and file-scoped policy cases."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import MANIFEST, RESOURCE, SDK, authored, config_path, gradle, manifest


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ARCHIVE = "0de360f4d1dfd4944232a13b7468ef44e3efd4df"
ARCHIVE_SHA = "2f5c2af021485baa9cabf8300c560e4d0ce2dd4f8e24e6d6a326d8e7cfae8d60"
STEM = "java/android/best-practice/network-security-config"
UPSTREAM_RULE = "nsc-pinning-without-expiration"
CANDIDATE = "android-nsc-pin-expiration-required"
SINGLE = "android-nsc-single-pin"
LINK = "android-manifest-cleartext-ignored-by-network-security-config"
ADJACENT = (SINGLE, LINK)
PINNED_RAW = "pins/raw/network-security-config.xml"
SPLIT = ((93, 102), (104, 115), (118, 129))


def digest(data):
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def git(root, *args):
    return subprocess.run(
        ["git", "-C", root, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        env=dict(os.environ, GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
                 GIT_COMMITTER_DATE="2026-01-01T00:00:00Z"),
        capture_output=True, check=True, timeout=20,
    ).stdout


def add_files(root, sources):
    for path, source in sources.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.encode() if isinstance(source, str) else source)


def commit(root, message):
    git(root, "add", "--all")
    git(root, "commit", "--allow-empty", "-qm", message)
    return git(root, "rev-parse", "HEAD").decode().strip()


def config_policy(paths):
    return {
        ".autoreview/config.yaml": "artifactChecks:\n  androidPinExpirationPaths:\n"
        + "".join(f"    - {json.dumps(path)}\n" for path in sorted(paths))
    } if paths else {}


def site(location):
    return {"path": location["path"], "line": location["range"]["startLine"]}


def replay(cli, output, name, before, after, selected, policy=()):
    root = output / name
    root.mkdir()
    git(root, "init", "-q")
    add_files(root, before | config_policy(policy))
    base = commit(root, f"Declare Android configuration for {name}")
    add_files(root, after)
    head = commit(root, f"Stage Android pin-set evidence for {name}")
    receipt = output / (name + ".json")
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", receipt],
        cwd=root, env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache"),
                           AUTOREVIEW_FIXTURE_RULE_IDS=",".join(selected)),
        capture_output=True, timeout=70,
    )
    assert receipt.is_file(), run.stderr.decode(errors="replace")
    data = json.loads(receipt.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}, data["target"]
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode(errors="replace"))
    findings = [{"rule": item["source"].get("ruleId"), **site(item["location"]),
                 "related": [site(location) for location in item.get("relatedLocations", [])]}
                for item in data["findings"]]
    return {"base": base, "head": head, "policy_paths": sorted(policy), "analysis_coverage": coverage,
            "findings": sorted(findings, key=lambda item: (item["path"], item["line"], item["rule"] or ""))}


def marks(raw, label):
    expression = re.compile(rb"<!--\s*" + label.encode() + rb":\s*" + UPSTREAM_RULE.encode() + rb"\s*-->")
    return [index + 2 for index, line in enumerate(raw.splitlines()) if expression.search(line)]


def split_pins(raw):
    before, after, source_map = {}, {}, {}
    rows = raw.splitlines(keepends=True)
    for first, last in SPLIT:
        module = f"pins/selected-{first}/app"
        resource = f"{module}/{RESOURCE}"
        source = b"\n" * (first - 1) + b"".join(rows[first - 1:last])
        assert source.lstrip().startswith(b"<network-security-config>")
        assert source.rstrip().endswith(b"</network-security-config>")
        before[f"{module}/{SDK}"] = gradle()
        after[f"{module}/{MANIFEST}"] = manifest()
        after[resource] = source
        source_map[resource] = {"upstream_range": [first, last], "sha256": digest(source)}
    return before, after, source_map


def target_lines(receipt, rule):
    return [(item["path"], item["line"]) for item in receipt["findings"] if item["rule"] == rule]


def assert_adjacent(name, receipt):
    single, link = [], []
    if name == "selected_split":
        single = [(f"pins/selected-93/app/{RESOURCE}", 99)]
    if name.startswith("authored_"):
        single = [(config_path(case), 6) for case in
                  ("duplicate-pin-value", "past", "qualified", "unlinked", "valid")]
        single.append((config_path("qualified", RESOURCE.replace("/xml/", "/xml-v28/")), 6))
        link = [(config_path("valid", MANIFEST), 2)]
    assert target_lines(receipt, SINGLE) == sorted(single), (name, SINGLE, receipt)
    assert target_lines(receipt, LINK) == link, (name, LINK, receipt)


def assert_candidate(receipt, expected):
    actual = target_lines(receipt, CANDIDATE)
    assert actual == sorted(expected), (actual, sorted(expected))
    for item in receipt["findings"]:
        if item["rule"] != CANDIDATE:
            continue
        module = item["path"].split("/src/", 1)[0]
        related = {location["path"] for location in item["related"]}
        assert {f"{module}/{MANIFEST}", f"{module}/{SDK}"} <= related, item


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--candidate", metavar="DETECTOR_COMMIT")
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        checksum = hashlib.file_digest(binary, "sha256").hexdigest()
    if args.candidate:
        assert re.fullmatch(r"[0-9a-f]{40}", args.candidate), args.candidate
    else:
        assert checksum == ARCHIVE_SHA, checksum

    yaml = git(args.upstream, "show", f"{PIN}:{STEM}.yml")
    raw = git(args.upstream, "show", f"{PIN}:{STEM}.xml")
    assert f"- id: {UPSTREAM_RULE}\n".encode() in yaml
    positives, clean = marks(raw, "ruleid"), marks(raw, "ok")
    assert (positives, clean) == ([122], [97, 108]), (positives, clean)
    split_base, split_after, source_map = split_pins(raw)
    before, after = authored()
    controls = {path: {"sha256": digest(source), "anchors": [
        {"line": line, "contract": text.partition("<!-- control: ")[2].removesuffix(" -->").strip()}
        for line, text in enumerate(source.splitlines(), 1) if "<!-- control: " in text
    ]} for path, source in after.items()}
    selected = (*ADJACENT, CANDIDATE) if args.candidate else ADJACENT
    off = ()
    split_policy = tuple(source_map) if args.candidate else off
    with tempfile.TemporaryDirectory(prefix="autoreview-android-pin-") as directory:
        output = Path(directory)
        runs = {
            "raw": replay(args.cli, output, "raw", {}, {PINNED_RAW: raw}, selected),
            "selected_split": replay(args.cli, output, "selected_split", split_base, split_after,
                                     selected, split_policy),
            "authored_off": replay(args.cli, output, "authored_off", before, after, selected),
        }
        if args.candidate:
            included = tuple(path for path in after if "/res/xml" in path and path != config_path("excluded"))
            runs["authored_on"] = replay(args.cli, output, "authored_on", before, after, selected, included)
            runs["authored_excluded"] = replay(args.cli, output, "authored_excluded", before, after,
                                               selected, (config_path("valid"),))
    if args.candidate:
        expected = {
            "raw": [],
            "selected_split": [(f"pins/selected-118/app/{RESOURCE}", 122)],
            "authored_off": [],
            "authored_on": [(config_path("required"), 5), (config_path("duplicate-pin-value"), 5),
                           (config_path("nested"), 14)],
            "authored_excluded": [],
        }
        for name, receipt in runs.items():
            assert_candidate(receipt, expected[name])
    for name, receipt in runs.items():
        assert_adjacent(name, receipt)
    result = {"semgrep_pin": PIN, "detector_commit": args.candidate or ARCHIVE, "cli_sha256": checksum,
              "selected_rule_ids": selected, "pins": {"definition": STEM + ".yml", "fixture": STEM + ".xml",
              "upstream_rule_id": UPSTREAM_RULE, "definition_sha256": digest(yaml), "raw_sha256": digest(raw),
              "raw_path": PINNED_RAW, "positive_lines": positives, "clean_lines": clean,
              "split_source_map": source_map}, "controls": controls,
              "build_scripts": {path: digest(source) for path, source in before.items()}, "runs": runs}
    if args.compare:
        assert json.loads(json.dumps(result)) == json.loads(args.compare.read_bytes()), "Receipt changed"
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
