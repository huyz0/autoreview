"""Replay scoped Semgrep Registry metadata and rendered message policies."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


COMMON = runpy.run_path(str(Path(__file__).with_name("replay-cloud-policy-parity.py")))
PIN = COMMON["PIN"]
git = COMMON["git"]

REGISTRY = "semgrep-config-registry-metadata"
MESSAGE = "semgrep-config-message-format"
IDS = (REGISTRY, MESSAGE)

# Each fixture selects its own typed check. Independent pin files intentionally
# omit other security metadata fields to keep the upstream tests narrowly scoped.
FIXTURES = {
    "metadata-category": ("category", REGISTRY, [3], False),
    "metadata-technology": ("technology", REGISTRY, [18], False),
    "metadata-references": ("references", REGISTRY, [18], False),
    "metadata-license": ("registryManagedLicense", REGISTRY, [28], True),
    "metadata-confidence": ("confidence", REGISTRY, [27], True),
    "metadata-confidence-incorrect-value": ("confidence", REGISTRY, [14], True),
    "metadata-impact": ("impact", REGISTRY, [27], True),
    "metadata-impact-incorrect-value": ("impact", REGISTRY, [14], True),
    "metadata-likelihood": ("likelihood", REGISTRY, [27], True),
    "metadata-likelihood-incorrect-value": ("likelihood", REGISTRY, [13], True),
    "metadata-subcategory": ("subcategory", REGISTRY, [29], True),
    "metadata-subcategory-incorrect-value": ("subcategory", REGISTRY, [34], True),
    "message-whitespace": ("messageWhitespace", MESSAGE, [3], False),
    "multi-line-message": ("singleLineMessage", MESSAGE, [5, 12], False),
}

SCOPED_CLEAN = """rules:
  - id: security-rule
    message: >-
      Use explicit retries when the
      operation is safe to repeat.
    severity: WARNING
    languages: [python]
    pattern: retry($X)
    metadata:
      category: security
      confidence: HIGH
      impact: MEDIUM
      likelihood: LOW
      subcategory: [vuln, audit, secure default]
      technology: [python]
      references: [https://example.invalid/security]
  - id: local-correctness-rule
    message: "Choose a clearer result label."
    severity: INFO
    languages: [python]
    pattern: label($X)
    metadata:
      category: correctness
      confidence: reviewer-defined
      impact: null
      likelihood: false
      subcategory: custom-workflow
      technology: [python]
      references: [https://example.invalid/correctness]
      license: MIT
"""

RENDERED_CONTROLS = r"""rules:
  - id: accidental-extra-space
    message: "Use one separator.  Keep this on one line."
    severity: INFO
    languages: [python]
    pattern: label($X)
  - id: escaped-carriage-return
    message: "First sentence.\rNext sentence."
    severity: INFO
    languages: [python]
    pattern: label($X)
  - id: plain-wrapped-sentence
    message: >-
      Keep a single rendered line even when the
      source is wrapped for readability.
    severity: INFO
    languages: [python]
    pattern: label($X)
"""


def write_reference_controls(repo, scopes, expected):
    def rule(rule_id, references):
        return {
            "id": rule_id, "message": "Review the label.", "languages": ["python"],
            "severity": "INFO", "pattern": "label($X)",
            "metadata": {"category": "correctness", "references": references},
        }

    selected = "rules/json-references.json"
    document = json.dumps({"rules": [
        rule("valid-references", ["https://example.invalid/reference"]),
        rule("scalar-reference", "https://example.invalid/reference"),
    ]}, indent=2)
    (repo / selected).write_text(document)
    scopes.append({"paths": [selected], "checks": ["references"]})
    expected[REGISTRY][selected] = [
        index for index, line in enumerate(document.splitlines(), 1)
        if line.strip() == '"references": "https://example.invalid/reference"'
    ]
    assert len(expected[REGISTRY][selected]) == 1

    alias = "rules/references-alias.yml"
    aliased = SCOPED_CLEAN.replace(
        "references: [https://example.invalid/security]",
        "references: &sources [https://example.invalid/security]",
    ).replace(
        "references: [https://example.invalid/correctness]", "references: *sources",
    )
    (repo / alias).write_text(aliased)
    scopes.append({"paths": [alias], "checks": ["references"]})


def collect_fixture(repo, upstream, name, check, rule, anchors, adapt, scopes, upstream_paths, expected):
    upstream_path = f"yaml/semgrep/{name}.test.yaml"
    selected = f"rules/{name}.yaml"
    original = git(upstream, "show", f"{PIN}:{upstream_path}")
    (repo / selected).write_bytes(original)
    (repo / "examples" / f"{name}.yaml").write_bytes(original)
    upstream_paths[selected] = upstream_path
    scopes.append({"paths": [selected], "checks": [check]})
    if adapt:
        # Several pinned structural metadata fixtures end in a null patterns
        # declaration. Preserve anchors while adding a recognizable search rule.
        rows = original.decode().splitlines()
        match = [index for index, line in enumerate(rows) if line.strip() == "patterns:"]
        assert len(match) == 2, upstream_path
        for index in match:
            rows[index] = "    pattern: require($X)"
        selected = f"rules/{name}-with-formula.yaml"
        (repo / selected).write_text("\n".join(rows) + "\n")
        upstream_paths[selected] = upstream_path
        scopes.append({"paths": [selected], "checks": [check]})
    expected.setdefault(rule, {})[selected] = anchors


def replay(args, repo, output, base, label, entries, native_ids=IDS):
    config = repo / ".autoreview" / "config.yaml"
    config.write_text(json.dumps({"artifactChecks": {"semgrepAuthoring": entries}}))
    git(repo, "add", "--all")
    git(repo, "commit", "-qm", label)
    head = git(repo, "rev-parse", "HEAD").decode().strip()
    report_path = output / "report.json"
    subprocess.run(
        [args.cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--changed-lines", "--aspects", "correctness", "--report-json", report_path],
        cwd=repo, capture_output=True, check=True,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(native_ids), XDG_CACHE_HOME=str(output / "cache")),
    )
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"]["head"] == head
    assert not report.get("analysisCoverage"), (label, report.get("analysisCoverage"))
    hits = {}
    for finding in report["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in native_ids:
            loc = finding["location"]
            hits.setdefault(rule, {}).setdefault(loc["path"], []).append(loc["range"]["startLine"])
    for paths in hits.values():
        for lines in paths.values():
            lines.sort()
    return {"case": label, "fixture_commit": head, "exact_native_hits": hits}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("upstream", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("detector")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-semgrep-registry-") as directory:
        output = Path(directory)
        repo = output / "repo"
        for folder in (".autoreview", "rules", "examples"):
            (repo / folder).mkdir(parents=True)
        git(repo, "init", "-q")
        git(repo, "commit", "--allow-empty", "-qm", "Empty fixture base")
        base = git(repo, "rev-parse", "HEAD").decode().strip()
        scopes, expected, upstream_paths = [], {}, {}
        for name, (check, rule, lines, adapt) in FIXTURES.items():
            collect_fixture(repo, args.upstream, name, check, rule, lines, adapt,
                            scopes, upstream_paths, expected)

        clean = "rules/complete-policy.yml"
        (repo / clean).write_text(SCOPED_CLEAN)
        scopes.append({"paths": [clean], "checks": sorted({
            check for check, _, _, _ in FIXTURES.values() if check != "registryManagedLicense"
        })})
        rendered = "rules/rendered-controls.yml"
        (repo / rendered).write_text(RENDERED_CONTROLS)
        scopes.append({"paths": [rendered], "checks": ["messageWhitespace", "singleLineMessage"]})
        expected[MESSAGE][rendered] = [3, 8]
        write_reference_controls(repo, scopes, expected)
        licensed = {rule: dict(paths) for rule, paths in expected.items()}
        licensed[REGISTRY][clean] = [30]

        cases = [
            ("policy off", [], {}),
            ("matching policies and local license", scopes, expected),
            ("nonmatching path", [{**scope, "paths": ["vendor/**/*.yaml"]} for scope in scopes], {}),
            ("registry owns the explicit local license",
             [*scopes, {"paths": [clean], "checks": ["registryManagedLicense"]}], licensed),
        ]
        receipts = []
        for label, entries, expected_hits in cases:
            receipt = replay(args, repo, output, base, label, entries)
            assert receipt["exact_native_hits"] == expected_hits, (receipt, expected_hits)
            receipts.append(receipt)
        print(json.dumps({
            "semgrep_pin": PIN,
            "detector_commit": args.detector,
            "cli_sha256": hashlib.file_digest(args.cli.open("rb"), "sha256").hexdigest(),
            "rule_ids": IDS,
            "upstream_paths": upstream_paths,
            "cases": receipts,
        }, indent=2))


if __name__ == "__main__":
    main()
