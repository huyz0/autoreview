"""Replay the pinned JSP scripting definition and typed JSP/JSPX controls."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from xml.etree import ElementTree

from fixtures import ADJACENT, AUTHORED, DESCRIPTOR, POM, VIEWS, descriptor


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DETECTOR = "65446c7231c4bd53ec069b71d9d7c46acbc5cefa"
CLI_SHA = "6ca06edd45b3bb3bc49deaf98442674b084940e013126fb7deb1ead51db8015d"
STEM = "java/lang/security/audit/xss/jsp/no-scriptlets"
RAW = "pins/raw/no-scriptlets.jsp"
BOUND = "app/src/main/webapp/WEB-INF/views/strict/classic.jsp"
UPSTREAM = "no-scriptlets"
EL = "jsp-unescaped-request-parameter"
EVAL = "jsp-spring-eval-request-parameter"
SCRIPTING_INVALID = "jsp-scripting-prohibited-by-web-xml"
SCAN_IDS = (EL, EVAL)
JSP_XML = "{http://java.sun.com/JSP/Page}"
SCRIPTING = {"declaration", "expression", "scriptlet"}
EXPECTED_POLICY = {
    "raw": {},
    "bound_on": {BOUND: [5, 10, 13, 20]},
    "authored_on": {
        VIEWS + "/strict/classic.jsp": [3, 4, 5, 6, 8, 11],
        VIEWS + "/strict/document.jspx": [4, 5, 6],
        VIEWS + "/strict/plain.jsp": [2],
    },
    "authored_off": {},
}


def digest(source):
    return hashlib.sha256(source.encode() if isinstance(source, str) else source).hexdigest()


def git(root, *args):
    return subprocess.run(
        ["git", "-C", root, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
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


def report(cli, output, phase, before, after, candidate=False):
    root = output / phase
    root.mkdir()
    git(root, "init", "-q")
    put(root, before)
    base = commit(root, f"Establish JSP application and policy for {phase}")
    put(root, after)
    head = commit(root, f"Stage {phase} JSP fixtures")
    receipt = output / "report.json"
    receipt.unlink(missing_ok=True)
    selected_ids = SCAN_IDS + (SCRIPTING_INVALID,) if candidate else SCAN_IDS
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", receipt],
        cwd=root, env=dict(os.environ, XDG_CACHE_HOME=str(output / "cache"),
                           AUTOREVIEW_FIXTURE_RULE_IDS=",".join(selected_ids)),
        capture_output=True, timeout=70,
    )
    assert receipt.is_file(), run.stderr.decode(errors="replace")
    data = json.loads(receipt.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}, data["target"]
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode(errors="replace"))
    findings = [{"rule": item["source"].get("ruleId"), "path": item["location"]["path"],
                 "line": item["location"]["range"]["startLine"]} for item in data["findings"]]
    exact = [(item["rule"], item["path"], item["line"]) for item in findings if item["rule"] in SCAN_IDS]
    expected = [(EL, ADJACENT, 2)] if phase.startswith("authored_") else []
    assert exact == expected, (phase, exact, expected)
    result = {"base": base, "head": head, "analysis_coverage": coverage,
              "exact_adjacent_hits": exact,
              "other_findings": sorted([item for item in findings if item["rule"] not in selected_ids],
                                       key=lambda item: (item["path"], item["line"], item["rule"] or ""))}
    if candidate:
        mapped = {}
        for hit in data["findings"]:
            if hit["source"].get("ruleId") != SCRIPTING_INVALID:
                continue
            location = hit["location"]
            mapped.setdefault(location["path"], []).append(location["range"]["startLine"])
            assert [(site["path"], site["range"]["startLine"])
                    for site in hit["relatedLocations"]] == [(DESCRIPTOR, 10)], hit
        for lines in mapped.values():
            lines.sort()
        expected = EXPECTED_POLICY.get(phase, EXPECTED_POLICY["authored_on"] if phase == "descriptor_change_on" else {})
        assert mapped == expected, (phase, mapped, expected, coverage)
        skipped = sorted((entry["path"], entry["reason"]) for entry in coverage)
        expected_skips = [(VIEWS + "/strict/" + basename, "parse_failed")
                          for basename in ("invalid.jsp", "invalid.jspx")] if phase in ("authored_on", "descriptor_change_on") else []
        assert skipped == expected_skips, (phase, skipped, expected_skips)
        result["mapped_hits"] = mapped
    return result


def marks(raw, label):
    expression = re.compile(rb"<!--\s*" + label.encode() + rb":\s*" + UPSTREAM.encode() + rb"\s*-->")
    return [index + 2 for index, line in enumerate(raw.splitlines()) if expression.search(line)]


def xml_controls():
    result = {}
    for path, content in AUTHORED.items():
        if not path.endswith(".jspx"):
            continue
        try:
            document = ElementTree.fromstring(content)
        except ElementTree.ParseError as error:
            assert path.endswith("/strict/invalid.jspx"), (path, error)
            result[path] = {"parse_error_line": error.position[0]}
            continue
        tags = sorted(node.tag.removeprefix(JSP_XML) for node in document.iter()
                      if node.tag.startswith(JSP_XML) and node.tag.removeprefix(JSP_XML) in SCRIPTING)
        expected = sorted(SCRIPTING) if path.endswith("/strict/document.jspx") else []
        assert tags == expected, (path, tags, expected)
        result[path] = {"scripting_element_kinds": tags}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--candidate-sha")
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        checksum = hashlib.file_digest(binary, "sha256").hexdigest()
    if args.candidate_sha is None:
        assert checksum == CLI_SHA, checksum
    raw = git(args.upstream, "show", f"{PIN}:{STEM}.jsp")
    yaml = git(args.upstream, "show", f"{PIN}:{STEM}.yaml")
    assert re.search(rb"\bid:\s*" + UPSTREAM.encode() + rb"[ \t]*$", yaml, re.MULTILINE)
    positives, clean = marks(raw, "ruleid"), marks(raw, "ok")
    assert (positives, clean) == ([5, 10, 13, 20], [3]), (positives, clean)
    on, off = descriptor(True), descriptor(False)
    ElementTree.fromstring(on)
    ElementTree.fromstring(off)
    metadata_on = {"app/pom.xml": POM, DESCRIPTOR: on}
    metadata_off = {"app/pom.xml": POM, DESCRIPTOR: off}
    controls = {path: {
        "sha256": digest(source),
        "anchors": [{"line": line, "contract": text.partition("<!-- control: ")[2].removesuffix(" -->")}
                    for line, text in enumerate(source.splitlines(), 1) if "<!-- control: " in text],
    } for path, source in AUTHORED.items()}
    with tempfile.TemporaryDirectory(prefix="autoreview-jsp-scripting-") as directory:
        output = Path(directory)
        candidate = args.candidate_sha is not None
        result = {"semgrep_pin": PIN, "detector_commit": args.candidate_sha or DETECTOR, "cli_sha256": checksum,
                  "scan_rule_ids": SCAN_IDS + ((SCRIPTING_INVALID,) if candidate else ()),
                  "pinned": {"definition": STEM + ".yaml",
                  "fixture": STEM + ".jsp", "upstream_rule_id": UPSTREAM,
                  "mapped_native_ids": [SCRIPTING_INVALID] if candidate else [],
                  "raw_path": RAW, "bound_path": BOUND, "definition_sha256": digest(yaml),
                  "source_sha256": digest(raw), "positive_lines": positives, "clean_lines": clean},
                  "policies": {"descriptor_path": DESCRIPTOR, "on_sha256": digest(on), "off_sha256": digest(off),
                               "maven_war_project_sha256": digest(POM)},
                  "controls": controls, "xml_control_structure": xml_controls(),
                  "expected_bounded_policy_hits": EXPECTED_POLICY,
                  "runs": {
                      "raw": report(args.cli, output, "raw", {}, {RAW: raw}, candidate),
                      "bound_on": report(args.cli, output, "bound_on", metadata_on, {BOUND: raw}, candidate),
                      "authored_on": report(args.cli, output, "authored_on", metadata_on, AUTHORED, candidate),
                      "authored_off": report(args.cli, output, "authored_off", metadata_off, AUTHORED, candidate),
                  }}
        if candidate:
            result["runs"]["descriptor_change_on"] = report(
                args.cli, output, "descriptor_change_on", dict(metadata_off, **AUTHORED), {DESCRIPTOR: on}, True)
            overlap = """<jsp-property-group>
      <url-pattern>/WEB-INF/views/strict/*</url-pattern>
      <scripting-invalid>false</scripting-invalid>
    </jsp-property-group>"""
            ambiguous = on.replace("</jsp-config>", overlap + "</jsp-config>")
            result["runs"]["overlapping_scope"] = report(
                args.cli, output, "overlapping_scope", {DESCRIPTOR: ambiguous}, {BOUND: raw}, True)
    if args.compare:
        assert json.loads(json.dumps(result)) == json.loads(args.compare.read_bytes()), "Receipt changed"
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
