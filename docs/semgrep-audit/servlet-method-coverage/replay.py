"""Replay the pinned Servlet coverage audit and web-resource controls with AutoReview."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from xml.etree import ElementTree

from fixtures import FRAGMENT_NAME, WEB_XML, fixture_sources


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DETECTOR = "8fa137b4082abc79f752406b7613080dd7752e59"
CLI_SHA = "ab993a60d020d51ad5e94547796ec15070b8882eebcf27c730b4087face58335"
STEM = "java/servlets/security/security-constraint-http-method"
UPSTREAM = "security-constraint-http-method"
NATIVE = "java-servlet-uncovered-http-methods"
RAW = "pin/raw/security-constraint-http-method.xml"
BOUND = f"pin/app/{WEB_XML}"
CURRENT_AUTHORED = {
    "listed-role": [9, 10],
    "omitted-method": [9],
    "documentary": [9, 10],
    "no-protection": [9],
    "transport-only": [9],
    "broader-pattern": [9, 10],
    "annotation-shadowed": [9, 10],
    "included-fragment": [9, 10],
    "excluded-fragment": [9, 10],
    "metadata-complete": [9, 10],
}
EXPECTED_WEB_RESOURCE = {
    "listed-role": 8,
    "omitted-method": 8,
    "transport-only": 8,
    "broader-pattern": 8,
    "annotation-shadowed": 8,
    "excluded-fragment": 8,
    "metadata-complete": 8,
}


def digest(source):
    if isinstance(source, str):
        source = source.encode()
    return hashlib.sha256(source).hexdigest()


def git(root, *args):
    return subprocess.run(
        ["git", "-C", root, "-c", "maintenance.auto=false", "-c", "gc.auto=0",
         "-c", "user.name=Fixture Replay", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        env=dict(os.environ, GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
                 GIT_COMMITTER_DATE="2026-01-01T00:00:00Z"),
        capture_output=True, check=True, timeout=20,
    ).stdout


def put(root, sources):
    for path, source in sources.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.encode() if isinstance(source, str) else source)


def commit(root, message):
    git(root, "add", "--all")
    git(root, "commit", "--allow-empty", "-qm", message)
    return git(root, "rev-parse", "HEAD").decode().strip()


def location(record):
    return {"path": record["path"], "line": record["range"]["startLine"]}


def report(cli, output, phase, before, after, expected):
    root = output / phase
    root.mkdir()
    git(root, "init", "-q")
    put(root, before)
    base = commit(root, f"Establish Servlet method replay baseline for {phase}")
    put(root, after)
    head = commit(root, f"Stage {phase} Servlet method fixtures")
    receipt = output / f"{phase}.json"
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", receipt],
        cwd=root, env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache"),
                           AUTOREVIEW_FIXTURE_RULE_IDS=NATIVE),
        capture_output=True, timeout=45,
    )
    assert receipt.is_file(), run.stderr.decode(errors="replace")
    data = json.loads(receipt.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}, data["target"]
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode(errors="replace"))
    exact, others = [], []
    for item in data["findings"]:
        entry = {"rule": item["source"].get("ruleId"), **location(item["location"])}
        if entry["rule"] == NATIVE:
            entry["related"] = [location(point) for point in item.get("relatedLocations", [])]
            exact.append(entry)
        else:
            others.append(entry)
    exact.sort(key=lambda item: (item["path"], item["line"]))
    expected = [{"rule": NATIVE, "path": path, "line": line,
                 "related": [{"path": path, "line": method} for method in related]}
                for path, line, related in sorted(expected)]
    assert exact == expected, (phase, exact, expected)
    return {"base": base, "head": head, "analysis_coverage": coverage, "exact_native_hits": exact,
            "other_findings": sorted(others, key=lambda item: (item["path"], item["line"], item["rule"] or ""))}


def authored_hits(protected_only=False):
    for case, related in CURRENT_AUTHORED.items():
        if protected_only and case == "no-protection":
            continue
        descriptor = "docs/examples/WEB-INF/web.xml" if case == "documentary" else WEB_XML
        yield f"modules/{case}/{descriptor}", 8, related


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--candidate-commit", metavar="SHA",
                        help="verify the narrowed descriptor rule with a test-built candidate CLI")
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    if args.candidate_commit and not re.fullmatch(r"[0-9a-f]{40}", args.candidate_commit):
        parser.error("--candidate-commit requires a full Git commit SHA")
    with args.cli.open("rb") as binary:
        checksum = hashlib.file_digest(binary, "sha256").hexdigest()
    if not args.candidate_commit:
        assert checksum == CLI_SHA, checksum
    raw = git(args.upstream, "show", f"{PIN}:{STEM}.xml")
    yaml = git(args.upstream, "show", f"{PIN}:{STEM}.yaml")
    assert re.search(rb"\bid:\s*" + UPSTREAM.encode() + rb"[ \t]*$", yaml, re.MULTILINE)
    assert re.search(rb"pattern:\s*<http-method>\$X</http-method>", yaml)
    lines = raw.splitlines()
    positives = [index + 2 for index, line in enumerate(lines) if b"ruleid: " + UPSTREAM.encode() in line]
    assert positives == [71, 73], positives
    assert b"<url-pattern>/admin/*</url-pattern>" in lines[68]
    assert [lines[line - 1].strip() for line in positives] == [b"<http-method>GET</http-method>",
                                                               b"<http-method>POST</http-method>"]
    assert not any(b"ok: " + UPSTREAM.encode() in line for line in lines)
    base, head = fixture_sources()
    for path, source in head.items():
        document = ElementTree.fromstring(source)
        if path.endswith("web.xml"):
            assert document.findtext(".//{*}servlet-mapping/{*}url-pattern") == "/reports/export"
        else:
            assert document.findtext("{*}name") == FRAGMENT_NAME
    with tempfile.TemporaryDirectory(prefix="autoreview-servlet-method-") as directory:
        output = Path(directory)
        result = {"semgrep_pin": PIN, "detector_commit": args.candidate_commit or DETECTOR,
                  "cli_sha256": checksum,
                  "scan_rule_ids": [NATIVE],
                  "pinned": {"definition": STEM + ".yaml", "fixture": STEM + ".xml",
                             "upstream_rule_id": UPSTREAM, "raw_path": RAW, "bound_path": BOUND,
                             "definition_sha256": digest(yaml), "source_sha256": digest(raw),
                             "positive_lines": positives, "clean_lines": []},
                  "source_sha256": {path: digest(source) for path, source in (base | head).items()},
                  "expected_effective_web_resource_hits": EXPECTED_WEB_RESOURCE,
                  "runs": {"raw": report(args.cli, output, "raw", {}, {RAW: raw}, []),
                           "canonical": report(args.cli, output, "canonical", {}, {BOUND: raw},
                                               [(BOUND, 69, [71, 73])]),
                           "authored": report(args.cli, output, "authored", base, head,
                                              authored_hits(protected_only=bool(args.candidate_commit)))}}
    if args.compare:
        assert json.loads(json.dumps(result)) == json.loads(args.compare.read_bytes()), "Receipt changed"
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
