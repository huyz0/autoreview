"""Replay scoped CWE and OWASP metadata format against the pinned rule set."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import tempfile


COMMON = runpy.run_path(str(Path(__file__).with_name("replay-semgrep-registry-metadata.py")))
PIN = COMMON["PIN"]
RULE = COMMON["REGISTRY"]
git = COMMON["git"]
replay = COMMON["replay"]

FIXTURES = {
    "metadata-cwe": ("cweFormat", [17, 25, 33]),
    "metadata-owasp": ("owaspFormat", [17, 25, 33, 55, 57]),
}

# The pinned OWASP scalar accepts an unpadded historical A-number and a
# description. Sequence items use a two-digit A-number and a four-digit year.
# Match the full tag and constrain each A-number to 1–10. The pinned sequence
# regex can also accept A00, A11–A19 and an otherwise unrelated matching substring.
VALID_YAML = """rules:
  - id: explicit-retry
    message: Choose an explicit retry policy with limits.
    severity: INFO
    languages: [python]
    pattern: retry($X)
    metadata:
      cwe:
        - "CWE-400: Uncontrolled Resource Consumption"
        - >-
          CWE-770: Allocation of Resources Without Limits or Throttling
      owasp:
        - A04:2021 - Insecure Design
        - A06:2025 - Insecure Design
  - id: legacy-owasp-scalar
    message: Prefer an explicit failure path.
    severity: INFO
    languages: [python]
    pattern: label($X)
    metadata:
      owasp: "A2: Cryptographic Failures"
"""

INVALID_YAML = """rules:
  - id: invalid-taxonomy-entries
    message: Choose an explicit retry policy with limits.
    severity: INFO
    languages: [python]
    pattern: retry($X)
    metadata:
      cwe:
        - "CWE-400: Uncontrolled Resource Consumption"
        - "label CWE-770: Allocation of Resources Without Limits or Throttling"
      owasp:
        - A05:2021 - Security Misconfiguration
        - A00:2021 - Security Misconfiguration
        - A11:2021 - Security Misconfiguration
        - Unrelated text A05:2021 - Security Misconfiguration
"""

JSON_CONTROL = """{
  "rules": [
    {
      "id": "bad-owasp-list-item",
      "message": "Choose an explicit retry policy with limits.",
      "severity": "INFO",
      "languages": ["python"],
      "pattern": "retry($X)",
      "metadata": {
        "owasp": [
          "A05:2021 - Security Misconfiguration",
          "A5:2021 - Security Misconfiguration"
        ]
      }
    }
  ]
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("upstream", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("detector")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-semgrep-taxonomy-") as directory:
        output = Path(directory)
        repo = output / "repo"
        for folder in (".autoreview", "rules", "examples"):
            (repo / folder).mkdir(parents=True)
        git(repo, "init", "-q")
        git(repo, "commit", "--allow-empty", "-qm", "Empty fixture base")
        base = git(repo, "rev-parse", "HEAD").decode().strip()
        scopes, upstream_paths, expected = [], {}, {}
        for name, (check, lines) in FIXTURES.items():
            upstream_path = f"yaml/semgrep/{name}.test.yaml"
            content = git(args.upstream, "show", f"{PIN}:{upstream_path}")
            selected = f"rules/{name}.yaml"
            (repo / selected).write_bytes(content)
            (repo / "examples" / f"{name}.yaml").write_bytes(content)
            scopes.append({"paths": [selected], "checks": [check]})
            upstream_paths[selected] = upstream_path
            expected[selected] = lines

        clean = "rules/clean-taxonomy.yml"
        bad = "rules/invalid-taxonomy.yml"
        json_control = "rules/taxonomy.json"
        (repo / clean).write_text(VALID_YAML)
        (repo / bad).write_text(INVALID_YAML)
        (repo / json_control).write_text(JSON_CONTROL)
        scopes.extend([
            {"paths": [clean, bad], "checks": ["cweFormat", "owaspFormat"]},
            {"paths": [json_control], "checks": ["owaspFormat"]},
        ])
        expected[bad] = [10, 13, 14, 15]
        expected[json_control] = [12]
        cases = [
            ("policy off", [], {}),
            ("matching taxonomy policy", scopes, {RULE: expected}),
            ("nonmatching path", [{**scope, "paths": ["vendor/**/*"]} for scope in scopes], {}),
        ]
        receipts = []
        for label, entries, expected_hits in cases:
            receipt = replay(args, repo, output, base, label, entries, native_ids=(RULE,))
            assert receipt["exact_native_hits"] == expected_hits, (receipt, expected_hits)
            receipts.append(receipt)
        print(json.dumps({
            "semgrep_pin": PIN,
            "detector_commit": args.detector,
            "cli_sha256": hashlib.file_digest(args.cli.open("rb"), "sha256").hexdigest(),
            "rule_id": RULE,
            "upstream_paths": upstream_paths,
            "cases": receipts,
        }, indent=2))


if __name__ == "__main__":
    main()
