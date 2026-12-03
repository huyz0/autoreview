"""Replay pinned Python encoding and read-only handles using the static CLI.

Usage: python3 replay-python-file-io-policies.py CLI UPSTREAM DETECTOR_COMMIT
"""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ENCODING = "python-open-text-encoding-required"
WRITE = "python-write-to-read-only-file"
FIXTURES = (
    (
        ENCODING,
        "python/lang/best-practice/unspecified-open-encoding.py",
        "encoding_pinned.py",
        [3, 8, 15, 21, 26],
        [31, 36, 41, 46, 51, 56, 61, 66, 71, 76],
    ),
    (
        WRITE,
        "python/lang/correctness/writing-to-file-in-read-mode.py",
        "write_pinned.py",
        [11, 17],
        [4],
    ),
)


def git(root, *args):
    return subprocess.check_output(
        [
            "git", "-C", root, "-c", "user.name=Fixture replay",
            "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
            *args,
        ],
        stderr=subprocess.PIPE,
    )


def commit(repo, title):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", title)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def write_pinned(repo, upstream):
    provenance = []
    for rule, upstream_path, path, positives, clean in FIXTURES:
        source = git(upstream, "show", f"{PIN}:{upstream_path}")
        (repo / path).write_bytes(source)
        provenance.append({
            "native_rule_id": rule,
            "upstream_path": upstream_path,
            "snapshot_path": path,
            "upstream_sha256": hashlib.sha256(source).hexdigest(),
            "pinned_positive_lines": positives,
            "pinned_clean_lines": clean,
        })
    return provenance


def write_supplemental(repo):
    (repo / "encoding_controls.py").write_text("""from pathlib import Path


def read_utf8(path):
    with open(path, encoding="utf-8") as source:
        return source.read()


def read_intentional_locale(path):
    with open(path, encoding="locale") as source:
        return source.read()


def read_binary(path):
    with open(path, "rb") as source:
        return source.read()


def read_supplied_mode(path, read_mode):
    with open(path, read_mode) as source:
        return source.read()


def read_with_custom_opener(open, path):
    with open(path) as source:
        return source.read()


def read_path_with_encoding(path):
    with Path(path).open(encoding="utf-8") as source:
        return source.read()
""")
    (repo / "encoding_valid_nested_path.py").write_text("""import os


def read_message(directory):
    with open(os.path.join(directory, "message.txt")) as source:
        return source.read()
""")
    (repo / "encoding_path_default.py").write_text("""from pathlib import Path

def read_path_default(path):
    with Path(path).open(encoding=None) as source:
        return source.read()
""")
    (repo / "write_controls.py").write_text("""def write_writable(path):
    with open(path, "wb") as handle:
        handle.write(b"output")


def write_to_replacement(input_path, output_path):
    handle = open(input_path, "rb")
    handle.close()
    handle = open(output_path, "wb")
    handle.write(b"output")
    handle.close()


def pass_to_inner(path, output):
    def write_to_argument(handle):
        handle.write(b"output")

    with open(path, "rb") as handle:
        handle.read()
    write_to_argument(output)
""")
    (repo / "write_valid_binary.py").write_text("""def write_read_only(path):
    with open(path, "rb") as handle:
        handle.write(b"output")
""")


def replay(cli, repo, output, base, head):
    report = output / "report.json"
    report.unlink(missing_ok=True)
    result = subprocess.run(
        [
            cli, "diff", "--base", base, "--head", head, "--expected-head", head,
            "--static-only", "--report-json", report,
        ],
        cwd=repo,
        capture_output=True,
        env=dict(
            os.environ,
            AUTOREVIEW_FIXTURE_RULE_IDS=f"{ENCODING},{WRITE}",
            XDG_CACHE_HOME=str(output / "cache"),
        ),
    )
    assert report.is_file(), result.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    coverage = data.get("analysisCoverage", [])
    assert result.returncode == 0 or (result.returncode == 1 and coverage), result.stderr.decode()
    hits = []
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in (ENCODING, WRITE):
            location = finding["location"]
            hits.append([rule, location["path"], location["range"]["startLine"]])
    return sorted(hits), coverage


def main():
    cli, upstream = (Path(arg).resolve(strict=True) for arg in sys.argv[1:3])
    with tempfile.TemporaryDirectory(prefix="autoreview-python-file-io-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty fixture base")
        provenance = write_pinned(repo, upstream)
        write_supplemental(repo)
        config_path = repo / ".autoreview" / "config.yaml"
        config_path.parent.mkdir()

        encoding_hits = [
            [ENCODING, "encoding_pinned.py", line] for line in FIXTURES[0][3]
        ] + [
            [ENCODING, "encoding_valid_nested_path.py", 5],
            [ENCODING, "encoding_path_default.py", 4],
            # The read-only-write fixture also contains two text-mode opens.
            [ENCODING, "write_pinned.py", 1],
            [ENCODING, "write_pinned.py", 8],
        ]
        write_hits = [
            [WRITE, "write_pinned.py", line] for line in FIXTURES[1][3]
        ] + [[WRITE, "write_valid_binary.py", 3]]
        cases = []
        for case, config, expected in (
            ("encoding policy disabled", "{}\n", write_hits),
            (
                "explicit text encoding required",
                "artifactChecks:\n  pythonExplicitTextEncoding: true\n",
                write_hits + encoding_hits,
            ),
        ):
            config_path.write_text(config)
            head = commit(repo, case)
            observed, coverage = replay(cli, repo, output, base, head)
            assert observed == sorted(expected), (case, observed, expected)
            cases.append({
                "case": case,
                "fixture_commit": head,
                "exact_native_hits": observed,
                "other_analysis_coverage": coverage,
            })
        print(json.dumps({
            "semgrep_pin": PIN,
            "detector_commit": sys.argv[3],
            "cli_sha256": hashlib.file_digest(cli.open("rb"), "sha256").hexdigest(),
            "pinned_fixtures": provenance,
            "fixture_semantics": [
                ("Pinned encoding line 21 passes a keyword unsupported by os.path.join. "
                 "The finding is on the outer open call. The supplemental case uses valid "
                 "nested path arguments."),
                ("Pinned read-only line 17 also passes text to a binary handle. The "
                 "supplemental case passes bytes to isolate the read-only defect."),
                ("Supplemental clean cases cover explicit UTF-8 and locale encodings, "
                 "binary and caller-supplied modes, custom open, writable handles, "
                 "and rebinding and parameter shadowing."),
            ],
            "cases": cases,
        }, indent=2))


if __name__ == "__main__":
    main()
