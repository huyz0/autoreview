"""Replay four pinned ASP.NET diagnostics definitions with exact native rule filters."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from xml.etree import ElementTree

from controls import CONTROLS

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DEBUG = "aspnet-web-config-debug-enabled"
TRACE = "aspnet-web-config-trace-enabled"
DIRECTORY = "csharp-aspnet-directory-browsing-enabled"
EXCEPTION = "csharp-aspnet-unguarded-developer-exception-page"
RULES = DEBUG, TRACE, DIRECTORY, EXCEPTION
FIXTURES = (
    ("csharp/dotnet/security", "net-webconfig-debug", "web.config", DEBUG),
    ("csharp/dotnet/security", "net-webconfig-trace-enabled", "web.config", TRACE),
    ("csharp/dotnet/security/audit", "open-directory-listing", "cs", DIRECTORY),
    ("csharp/lang/security", "stacktrace-disclosure", "cs", EXCEPTION),
)
EXPECTED = {
    "raw": {},
    "normalized": {
        "normalized/net-webconfig-debug/1/Web.config": {DEBUG: [7], TRACE: [9]},
        "normalized/net-webconfig-trace-enabled/1/Web.config": {DEBUG: [6], TRACE: [9]},
    },
    "controls": {
        "classic/active/Web.config": {DEBUG: [3], TRACE: [4]},
        "classic/child-enable/Web.config": {DEBUG: [8], TRACE: [9]},
        "classic/child-override/Web.config": {DEBUG: [3], TRACE: [4]},
        "classic/machine-policy/Site/Web.config": {DEBUG: [3], TRACE: [4]},
        "classic/transformed/Web.config": {DEBUG: [3], TRACE: [4]},
        "core/directory-startup/Startup.cs": {DIRECTORY: [12]},
        "core/exception-direct/Program.cs": {EXCEPTION: [4]},
    },
}

CANDIDATE = {
    "raw": EXPECTED["raw"],
    "normalized": {
        **EXPECTED["normalized"],
        "normalized/open-directory-listing/1/Startup.cs": {DIRECTORY: [19]},
    },
    "controls": {
        **EXPECTED["controls"],
        "core/directory-startup/Startup.cs": {DIRECTORY: [12, 22]},
        "core/directory-direct/Program.cs": {DIRECTORY: [6]},
        "core/directory-fileserver/Program.cs": {DIRECTORY: [6]},
        "core/exception-pipeline/Program.cs": {EXCEPTION: [5]},
        "core/exception-nondevelopment/Program.cs": {EXCEPTION: [6]},
        "core/exception-bound-startup/Program.cs": {EXCEPTION: [19]},
    },
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def git(repo, *args):
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "user.name=Fixture replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        stderr=subprocess.PIPE,
    )


def write(repo, relative, data):
    path = repo / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def commit(repo, label):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", label)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def anchors(source, rule, marker):
    pattern = re.compile(r"(//|#)\s*" + marker + r"\s*:\s*" + re.escape(rule) + r"\s*$")
    return [index + 1 for index, line in enumerate(source.splitlines(), 1)
            if pattern.search(line)]


def normalized_configs(source, rule):
    rows = source.splitlines(keepends=True)
    start = 0
    index = 0
    for end, line in enumerate(rows, 1):
        if line.strip() != "</configuration>":
            continue
        index += 1
        while rows[start].strip() == "":
            start += 1
        section = "".join(rows[start:end])
        data = re.sub(r"(?m)^([ \t]*)#(.*)$", r"\1<!--\2 -->", section).encode()
        ElementTree.fromstring(data)
        yield f"normalized/{rule}/{index}/Web.config", data, start + 1, end, 0
        start = end


def normalized_cs(source, rule):
    rows = source.splitlines(keepends=True)
    starts = [index for index, line in enumerate(rows) if line.startswith("public void Configure")]
    imports = ("using Microsoft.AspNetCore.Builder;\n"
               "using Microsoft.AspNetCore.Hosting;\n"
               "using Microsoft.Extensions.DependencyInjection;\n"
               "using Microsoft.Extensions.Hosting;\n")
    shared = ("using System.IO;\n"
              "using Microsoft.Extensions.FileProviders;\n") if rule == "open-directory-listing" else ""
    for index, (start, end) in enumerate(zip(starts, starts[1:] + [len(rows)]), 1):
        field = "static readonly string[] args = System.Array.Empty<string>();\n" if shared else ""
        prefix = imports + shared + f"class Pin{index} {{\n" + field
        source_part = "".join(rows[start:end])
        data = (prefix + source_part + "\n}\n").encode()
        yield f"normalized/{rule}/{index}/Startup.cs", data, start + 1, end, prefix.count("\n")


def add_upstream(repo, upstream, normal):
    evidence = []
    for directory, rule, extension, native in FIXTURES:
        definition = f"{directory}/{rule}.yaml"
        fixture = f"{directory}/{rule}.{extension}"
        definition_contents = git(upstream, "show", f"{PIN}:{definition}")
        source = git(upstream, "show", f"{PIN}:{fixture}")
        assert f"id: {rule}".encode() in definition_contents, definition
        raw_path = f"raw/{rule}/{Path(fixture).name}"
        source_text = source.decode()
        item = {
            "upstream_definition": definition,
            "upstream_fixture": fixture,
            "upstream_rule_id": rule,
            "native_rule_id": native,
            "definition_sha256": digest(definition_contents),
            "raw_path": raw_path,
            "raw_sha256": digest(source),
            "upstream_marker_anchors": anchors(source_text, rule, "ruleid"),
            "upstream_ok_anchors": anchors(source_text, rule, "ok"),
        }
        if normal:
            render = normalized_cs if extension == "cs" else normalized_configs
            item["normalized"] = []
            for path, data, first, last, prefix_lines in render(source_text, rule):
                write(repo, path, data)
                item["normalized"].append({"path": path, "sha256": digest(data),
                                           "raw_first_line": first, "raw_last_line": last,
                                           "prefix_lines": prefix_lines})
        else:
            write(repo, raw_path, source)
        evidence.append(item)
    return evidence


def review(cli, repo, output, base, scope):
    head = commit(repo, scope)
    report = output / "report.json"
    report.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--aspects", "security", "--static-only", "--report-json", report],
        cwd=repo,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(RULES),
                 XDG_CACHE_HOME=str(output / "cache")),
        capture_output=True,
    )
    assert report.is_file(), run.stderr.decode(errors="replace")
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"]["head"] == head
    coverage = data.get("analysisCoverage", [])
    assert not coverage and run.returncode == 0, (coverage, run.returncode, run.stderr.decode())
    exact = {}
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        assert rule in RULES, finding
        site = finding["location"]
        exact.setdefault(site["path"], {}).setdefault(rule, []).append(site["range"]["startLine"])
    return {"case": scope, "fixture_commit": head, "analysis_coverage": coverage,
            "exact_native_hits": {
                path: {rule: sorted(lines) for rule, lines in rules.items()}
                for path, rules in exact.items()
            }}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("detector_commit")
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--candidate", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-aspnet-diagnostics-") as work:
        output = Path(work)
        matrix = []
        evidence = []
        controls = {}
        for label, expected in (CANDIDATE if args.candidate else EXPECTED).items():
            repo = output / label
            repo.mkdir()
            git(repo, "init", "-q")
            base = commit(repo, "Empty fixture base")
            if label == "controls":
                for path, source in CONTROLS.items():
                    data = source.encode()
                    controls[path] = digest(data)
                    write(repo, path, data)
            else:
                evidence = add_upstream(repo, args.upstream, label == "normalized")
            case = review(args.cli, repo, output, base, label)
            assert case["exact_native_hits"] == expected, (label, case, expected)
            matrix.append(case)
    result = json.dumps({"semgrep_pin": PIN, "detector_commit": args.detector_commit,
                         "cli_sha256": digest(args.cli.read_bytes()), "fixtures": evidence,
                         "control_sha256": controls, "cases": matrix}, indent=2) + "\n"
    if args.receipt:
        args.receipt.write_text(result)
    else:
        print(result, end="")


if __name__ == "__main__":
    main()
