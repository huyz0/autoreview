"""Verify OCaml standard library detections with explicit project context."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
STR = "ocaml-string-sub-has-str-helper"
PERVASIVES = "ocaml-deprecated-pervasives"
COMPARE = "ocaml-integer-self-compare"
EQUAL = "ocaml-integer-self-equality"
DUNE = "(library (name demo) (libraries str))\n"
OPAM = 'opam-version: "2.0"\ndepends: ["ocaml" {>= "4.08"}]\n'
TYPED = """let classify (number_class : Pervasives.fpclass) =
  match number_class with
  | Pervasives.FP_normal -> true
  | _ -> false
"""


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        capture_output=True, check=True,
    ).stdout


def commit(repo, label):
    git(repo, "add", "-A")
    git(repo, "commit", "--allow-empty", "-qm", label)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def put(repo, path, content):
    dest = repo / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(content.encode() if isinstance(content, str) else content)


def pinned(tree, stem, markers):
    definition = git(tree, "show", f"{PIN}:{stem}.yaml")
    source = git(tree, "show", f"{PIN}:{stem}.ml")
    for rule, expected in markers.items():
        assert re.search(rf"^\s*- id: {rule}\s*$", definition.decode(), re.MULTILINE)
        actual = [
            line + 1 for line, value in enumerate(source.decode().splitlines(), 1)
            if re.fullmatch(rf"\s*\(\*\s*ruleid:\s*{rule}\s*\*\)", value)
        ]
        assert actual == expected, (rule, actual, expected)
    evidence = {
        "path": f"{stem}.ml",
        "markers": markers,
        "definition_sha256": hashlib.sha256(definition).hexdigest(),
        "fixture_sha256": hashlib.sha256(source).hexdigest(),
    }
    return source, evidence


def replay(cli, tree, repo):
    git(repo, "init", "-q")
    base = commit(repo, "Empty OCaml fixture baseline")
    string, string_evidence = pinned(tree, "ocaml/lang/best-practice/string", {
        "ocamllint-str-first-chars": [3],
        "ocamllint-str-string-after": [7],
        "ocamllint-str-last-chars": [11],
    })
    deprecated, deprecated_evidence = pinned(tree, "ocaml/lang/compatibility/deprecated", {
        "deprecated-pervasives": [3],
    })
    compare, compare_evidence = pinned(tree, "ocaml/lang/correctness/useless-compare", {
        "useless-compare": [3, 10],
    })
    equal, equal_evidence = pinned(tree, "ocaml/lang/correctness/useless-eq", {
        "useless-equal": [3],
    })
    put(repo, "comparison/fixture_compare.ml", compare)
    put(repo, "comparison/fixture_eq.ml", equal)
    put(repo, "comparison/float_controls.ml", (
        "let is_number (value : float) = value = value\n"
        "let sort_order (value : float) = Float.compare value value\n"
        "let distinct left right = Int.compare left right\n"
    ))
    put(repo, "dune-project", "(lang dune 3.10)\n")
    dune_cases = {
        "linked": DUNE,
        "unlinked": "(library (name demo))\n",
        "ambiguous": DUNE + "(library (name other))\n",
        "restricted": "(library (name demo) (modules Another) (libraries str))\n",
        "shadowed": DUNE,
        "shadowed_string": DUNE,
        "shadowed_stdlib": DUNE,
    }
    for directory, manifest in dune_cases.items():
        put(repo, f"{directory}/fixture_string.ml", string)
        put(repo, f"{directory}/dune", manifest)
    put(repo, "shadowed/str.ml", 'let first_chars s n = String.sub s 0 n\n')
    put(repo, "shadowed_string/string.ml", 'let sub _ _ _ = "project implementation"\n')
    put(repo, "shadowed_stdlib/stdlib.ml", 'module String = struct let sub _ _ _ = "project implementation" end\n')
    for directory in ("modern", "untargeted"):
        put(repo, f"{directory}/fixture_deprecated.ml", deprecated)
        put(repo, f"{directory}/typed.ml", TYPED)
    put(repo, "modern/demo.opam", OPAM)
    head = commit(repo, "Pinned source with independent configuration controls")
    report = repo.parent / "report.json"
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=repo, capture_output=True,
    )
    assert report.is_file(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    coverage = data.get("analysisCoverage", [])
    assert run.returncode == 0 or (run.returncode == 1 and coverage), run.stderr.decode()
    rules = {STR, PERVASIVES, COMPARE, EQUAL}
    assert not any(issue.get("rule") in rules for issue in coverage), coverage
    findings = []
    for item in data["findings"]:
        rule = item["source"].get("ruleId")
        if rule in rules:
            site = item["location"]
            findings.append((rule, site["path"], site["range"]["startLine"]))
    wanted = [(STR, "linked/fixture_string.ml", line) for line in (3, 7, 11)]
    wanted.extend([
        (PERVASIVES, "modern/fixture_deprecated.ml", 3),
        (PERVASIVES, "modern/typed.ml", 1),
        (PERVASIVES, "modern/typed.ml", 3),
        (COMPARE, "comparison/fixture_compare.ml", 3),
        (COMPARE, "comparison/fixture_compare.ml", 10),
        (EQUAL, "comparison/fixture_eq.ml", 3),
    ])
    assert sorted(findings) == sorted(wanted), {"wanted": wanted, "actual": findings}
    return {
        "upstream_pin": PIN,
        "cli_sha256": hashlib.sha256(cli.read_bytes()).hexdigest(),
        "pinned_fixtures": [
            string_evidence, deprecated_evidence, compare_evidence, equal_evidence,
        ],
        "dune_cases": dune_cases,
        "compiler_manifest": OPAM,
        "findings": sorted(findings),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ocaml-stdlib-") as temp:
        repo = Path(temp) / "repo"
        repo.mkdir()
        evidence = replay(args.cli.resolve(), args.upstream.resolve(), repo)
    content = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(content)
    else:
        print(content, end="")


if __name__ == "__main__":
    main()
