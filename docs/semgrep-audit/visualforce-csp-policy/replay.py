"""Replay paired Visualforce page and metadata policies."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CSP = "visualforce-csp-header-required"
API = "visualforce-csp-api-version-required"
HEADER = "generic/visualforce/security/ncino/xml/CSPHeaderAttribute"
VERSION = "generic/visualforce/security/ncino/xml/VisualForceAPIVersion"
META = "http://soap.sforce.com/2006/04/metadata"
FIXTURES = {
    HEADER: (".page", "csp-header-attribute", re.compile(r"<apex:page\b[^>]*>[\s\S]*?</apex:page>")),
    VERSION: (".page-meta.xml", "visualforce-page-api-version", re.compile(r"<ApexPage\b[^>]*>[\s\S]*?</ApexPage>")),
}
CONTROLS = {
    "false": ('<apex:page cspHeader="false"></apex:page>\n', "55.0", CSP),
    "dynamic": ('<apex:page cspHeader="{!enabled}"></apex:page>\n', "55.0", None),
    "old": ('<apex:page cspHeader="false"></apex:page>\n', "54.9", API),
    "foreign": ('<other:page></other:page>\n', "55.0", None),
    "companion": ('<apex:page cspHeader="true"></apex:page>\n', "55.0", None),
}


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        capture_output=True, check=True,
    ).stdout


def commit(repo, message):
    git(repo, "add", "-A")
    git(repo, "commit", "--allow-empty", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def metadata(version):
    return f'<ApexPage xmlns="{META}">\n  <apiVersion>{version}</apiVersion>\n</ApexPage>\n'


def write(repo, relative, source):
    path = repo / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source)


def observe(cli, repo, output, base, head):
    output.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", output], cwd=repo, capture_output=True,
    )
    assert output.is_file(), run.stderr.decode()
    data = json.loads(output.read_bytes())
    coverage = data.get("analysisCoverage", [])
    assert data["target"]["commits"]["head"] == head
    assert run.returncode == 0 or (run.returncode == 1 and coverage), run.stderr.decode()
    findings = [
        (item["source"]["ruleId"], item["location"]["path"], item["location"]["range"]["startLine"])
        for item in data["findings"] if item["source"].get("ruleId") in {API, CSP}
    ]
    issues = [
        (item["path"], item["reason"]) for item in coverage
        if item.get("analyzer") == "autoreview-templates"
        and (item.get("path") or "").endswith((".page", ".page-meta.xml"))
    ]
    return {"findings": sorted(findings), "coverage": sorted(issues)}


def replay(cli, upstream, directory):
    repo = directory / "repository"
    repo.mkdir()
    git(repo, "init", "-q")
    base = commit(repo, "Empty Visualforce fixture snapshot")
    receipts, expected = [], []
    issues = [("pinned/raw/header.page", "parse_failed"),
              ("pinned/raw/version.page-meta.xml", "parse_failed"),
              ("ui/foreign.page", "parse_failed")]
    for stem, (extension, rule, pattern) in FIXTURES.items():
        source = git(upstream, "show", f"{PIN}:{stem}{extension}")
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        assert re.search(rf"^\s*- id: {rule}\s*$", definition.decode(), re.MULTILINE)
        decoded = source.decode()
        marks = {}
        for line, content in enumerate(decoded.splitlines(), 1):
            label = re.fullmatch(rf"\s*<!--\s*(ruleid|ok):\s*{rule}\s*-->\s*", content)
            if label:
                marks[line + 1] = label[1]
        key = "header" if stem == HEADER else "version"
        raw_page = f"pinned/raw/{key}.page"
        write(repo, raw_page, decoded if stem == HEADER else CONTROLS["companion"][0])
        write(repo, raw_page + "-meta.xml", metadata("55.0") if stem == HEADER else decoded)
        slices = []
        for index, block in enumerate(pattern.finditer(decoded), 1):
            fragment = block.group()
            start = decoded.count("\n", 0, block.start()) + 1
            local_line = 1 if stem == HEADER else next(
                line for line, value in enumerate(fragment.splitlines(), 1) if "<apiVersion>" in value)
            original_line = start + local_line - 1
            assert original_line in marks, original_line
            page = f"pinned/split/{key}-{index}.page"
            write(repo, page, fragment + "\n" if stem == HEADER else CONTROLS["companion"][0])
            write(repo, page + "-meta.xml", metadata("55.0") if stem == HEADER else fragment + "\n")
            target = page if stem == HEADER else page + "-meta.xml"
            slices.append((original_line, target, local_line, marks[original_line]))
            if marks[original_line] == "ruleid":
                expected.append((CSP if stem == HEADER else API, target, local_line))
        assert len(slices) == len(marks), (len(slices), marks)
        receipts.append({"source": f"{stem}{extension}", "fixture_sha256": digest(source),
                         "definition_sha256": digest(definition), "mapped_slices": slices})

    for name, (source, version, detector) in CONTROLS.items():
        for prefix in ("ui", "outside"):
            page = f"{prefix}/{name}.page"
            write(repo, page, source)
            write(repo, page + "-meta.xml", metadata(version))
        if detector == CSP:
            expected.append((CSP, f"ui/{name}.page", 1))
        elif detector == API:
            expected.append((API, f"ui/{name}.page-meta.xml", 2))

    report = directory / "report.json"
    off = observe(cli, repo, report, base, commit(repo, "Fixtures without policy"))
    assert off == {"findings": [], "coverage": []}, off
    write(repo, ".autoreview/config.yaml",
          "artifactChecks:\n  visualforceCspPaths: ['pinned/**/*.page', 'ui/*.page']\n")
    scoped = commit(repo, "Enable Visualforce CSP policy")
    on = observe(cli, repo, report, base, scoped)
    assert on == {"findings": sorted(expected), "coverage": sorted(issues)}, (on, expected)
    write(repo, "ui/companion.page-meta.xml", metadata("54.0"))
    metadata_only = observe(cli, repo, report, scoped, commit(repo, "Lower only the companion API version"))
    assert metadata_only == {"findings": [(API, "ui/companion.page-meta.xml", 2)], "coverage": []}, metadata_only
    write(repo, "ui/companion.page-meta.xml", metadata("55.0"))
    restored = commit(repo, "Restore the supported API version")
    write(repo, "ui/companion.page", '<apex:page cspHeader="false"></apex:page>\n')
    page_only = observe(cli, repo, report, restored, commit(repo, "Disable CSP on the companion page"))
    assert page_only == {"findings": [(CSP, "ui/companion.page", 1)], "coverage": []}, page_only
    return {"upstream_pin": PIN, "cli_sha256": digest(cli.read_bytes()), "fixtures": receipts,
            "states": {"off": off, "on": on, "metadata_only": metadata_only, "page_only": page_only}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="visualforce-csp-replay-") as temp:
        receipt = replay(args.cli.resolve(), args.upstream.resolve(), Path(temp))
    output = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(output)
    else:
        print(output, end="")


if __name__ == "__main__":
    main()
