"""Replay thirteen pinned Semgrep language style definitions through one native policy."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "semgrep-config-canonical-language"
SOURCE = "yaml/semgrep/consistency"
CURRENT_REGISTRY = (
    "https://github.com/semgrep/semgrep/blob/f769b01a94fbe8cb4f71bc71a6590f37c0596b0a/"
    "cli/src/semgrep/semgrep_interfaces/lang.json"
)
OFFICIAL_DOCS = "https://docs.semgrep.dev/writing-rules/rule-syntax#language-extensions-and-languages-key-values"
PINNED_SPELLINGS = (
    ("bash", ("sh",)),
    ("cpp", ("c++",)),
    ("csharp", ("c#",)),
    ("dockerfile", ("docker",)),
    ("elixir", ("ex",)),
    ("go", ("golang",)),
    ("hcl", ("tf", "terraform")),
    ("js", ("javascript",)),
    ("kotlin", ("kt",)),
    ("python", ("py",)),
    ("regex", ("none",)),
    ("solidity", ("sol",)),
    ("ts", ("typescript",)),
)
RAW_POSITIVES = (
    ("javascript/lang/correctness/missing-template-string-indicator.yaml", (10, 10)),
    ("kotlin/lang/security/use-of-md5.yaml", (6,)),
    ("terraform/aws/security/aws-opensearchserverless-encrypted-with-cmk.yaml", (26,)),
)
PATHS = ["rules/**/*.yaml", "rules/**/*.yml"]


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay", "-c",
         "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def write(repo, relative, data):
    target = repo / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def language_rule(rule_id, language):
    # JSON strings are also valid YAML scalars. Regex-only patterns are valid
    # across the selected language analyzers.
    return [
        f"  - id: {rule_id}",
        f"    languages: [{json.dumps(language)}]",
        "    message: Example marker",
        "    severity: INFO",
        "    pattern-regex: example_marker",
    ]


def write_fixtures(repo, upstream):
    definitions, raw, expected = [], [], {}
    aliases = ["rules:"]
    canonical = ["rules:"]
    clean_path = "rules/controls/canonical.yml"
    alias_path = "rules/synthetic/all-pinned-aliases.yaml"

    for preferred, spellings in PINNED_SPELLINGS:
        rule_id = f"lang-consistency-{preferred}"
        source = f"{SOURCE}/{rule_id}.yaml"
        data = git(upstream, "show", f"{PIN}:{source}")
        assert f"id: {rule_id}".encode() in data
        assert f"fix: {preferred}".encode() in data
        record = {
            "upstream_definition": source,
            "upstream_id": rule_id,
            "definition_sha256": hashlib.sha256(data).hexdigest(),
            "preferred_language": preferred,
            "alternate_spellings": list(spellings),
            "synthetic_anchors": {},
        }
        definitions.append(record)
        canonical.extend(language_rule(f"preferred-{preferred}", preferred))
        for index, spelling in enumerate(spellings, 1):
            line = len(aliases) + 2
            aliases.extend(language_rule(f"alternate-{preferred}-{index}", spelling))
            expected.setdefault(alias_path, []).append(line)
            record["synthetic_anchors"][spelling] = {"path": alias_path, "line": line}

        # The pinned definition documents an alias in pattern metadata; its own
        # direct language is canonical YAML and must not match.
        write(repo, f"rules/definitions/{rule_id}.yaml", data)

    write(repo, alias_path, ("\n".join(aliases) + "\n").encode())
    canonical.extend(language_rule("ordinary-json", "json"))
    canonical.extend(language_rule("ordinary-generic", "generic"))
    canonical.extend((
        "  - id: nested-documentation",
        "    languages: [yaml]",
        "    message: Example marker",
        "    severity: INFO",
        "    pattern: example_marker",
        "    metadata:",
        "      languages: [py, javascript, terraform]",
    ))
    write(repo, clean_path, ("\n".join(canonical) + "\n").encode())
    write(repo, "rules/controls/unrelated.yaml", b"service:\n  languages: [py, sh]\n")

    for source, lines in RAW_POSITIVES:
        data = git(upstream, "show", f"{PIN}:{source}")
        path = f"rules/raw/{Path(source).name}"
        write(repo, path, data)
        expected[path] = list(lines)
        raw.append({
            "snapshot_path": path,
            "pinned_path": source,
            "raw_sha256": hashlib.sha256(data).hexdigest(),
            "exact_native_lines": list(lines),
        })

    write(repo, "ignored/nonmatching-path.yaml",
          ("\n".join(["rules:", *language_rule("out-of-scope", "py")]) + "\n").encode())
    return definitions, raw, expected


def replay(cli, repo, output, base, label, scopes):
    config = {"artifactChecks": {"semgrepAuthoring": scopes}} if scopes else {}
    write(repo, ".autoreview/config.yaml", json.dumps(config).encode())
    head = commit(repo, label)
    report_path = output / "report.json"
    report_path.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--aspects", "correctness", "--static-only", "--report-json", report_path],
        cwd=repo,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=RULE,
                 XDG_CACHE_HOME=str(output / "cache")),
        capture_output=True,
    )
    assert report_path.is_file(), run.stderr.decode()
    report = json.loads(report_path.read_bytes())
    assert report["target"]["commits"]["head"] == head
    assert run.returncode == 0 and not report.get("analysisCoverage"), (
        run.returncode, report.get("analysisCoverage"), run.stderr.decode(),
    )
    hits = {}
    for finding in report["findings"]:
        if finding["source"].get("ruleId") != RULE:
            continue
        location = finding["location"]
        hits.setdefault(location["path"], []).append(location["range"]["startLine"])
    return {"case": label, "fixture_commit": head,
            "exact_native_hits": {path: sorted(lines) for path, lines in hits.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("upstream", type=lambda arg: Path(arg).resolve(strict=True))
    parser.add_argument("detector_commit")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-semgrep-canonical-language-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        definitions, raw, expected = write_fixtures(repo, args.upstream)
        scope = {"paths": PATHS, "checks": ["canonicalLanguages"]}
        cases = []
        for label, scopes, wanted in (
            ("repository policy off", [], {}),
            ("matching path", [scope], expected),
            ("nonmatching path", [{**scope, "paths": ["other/**/*.yaml"]}], {}),
        ):
            case = replay(args.cli, repo, output, base, label, scopes)
            assert case["exact_native_hits"] == wanted, (case, wanted)
            cases.append(case)
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": args.detector_commit,
        "cli_sha256": hashlib.sha256(args.cli.read_bytes()).hexdigest(),
        "native_rule_id": RULE,
        "upstream_definitions": definitions,
        "raw_positive_fixtures": raw,
        "controls": [
            "rules/controls/canonical.yml",
            "rules/controls/unrelated.yaml",
            "rules/definitions/*.yaml",
            "ignored/nonmatching-path.yaml",
        ],
        "language_evidence": {
            "official_syntax": OFFICIAL_DOCS,
            "language_registry": CURRENT_REGISTRY,
            "notes": [
                ("The pinned consistency definitions have no dedicated test file. "
                 "The replay includes their raw declarations, three raw positive examples "
                 "from the same pin, and synthetic positives for each pinned alternate."),
                ("The policy follows the pinned style. The current language registry gives "
                 "Terraform the canonical ID terraform and continues to accept hcl and tf."),
            ],
        },
        "cases": cases,
    }, indent=2))


if __name__ == "__main__":
    main()
