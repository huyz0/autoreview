"""Replay immutable Java pins and authored Servlet controls with AutoReview."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import CONTROLS, DESCRIPTOR, SESSION_DESCRIPTOR


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
CHECKPOINT = "8c9742e69033c595a9530091f3dc91ec71474c1f"
CLI_SHA256 = "a26ef314346019a2396e968fc0f93079fcaeb098149a3501da5853546fdb7ec5"
COOKIE_GENERIC = "java-insecure-cookie"
HTTP_ONLY = "java-servlet-session-cookie-missing-http-only"
SECURE = "java-servlet-session-cookie-missing-secure"
CORS = "java-permissive-cors"
EQUALITY = "java-self-comparison"
NATIVE = {COOKIE_GENERIC, HTTP_ONLY, SECURE, CORS, EQUALITY}
COOKIE_IMPORTS = ("javax.servlet.http.Cookie", "javax.servlet.http.HttpServletResponse")

PINS = {
    "cookie-missing-httponly": (
        "java/lang/security/audit/cookie-missing-httponly", (COOKIE_GENERIC, HTTP_ONLY)
    ),
    "cookie-missing-secure-flag": (
        "java/lang/security/audit/cookie-missing-secure-flag", (COOKIE_GENERIC, SECURE)
    ),
    "url-rewriting": ("java/lang/security/audit/url-rewriting", ()),
    "permissive-cors": ("java/lang/security/audit/permissive-cors", (CORS,)),
    "eqeq": ("java/lang/correctness/eqeq", (EQUALITY,)),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        env=dict(os.environ, GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
                 GIT_COMMITTER_DATE="2026-01-01T00:00:00Z"),
        check=True, capture_output=True, timeout=15,
    ).stdout


def commit(repo, message):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", message)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def put(repo, relpath, source):
    path = repo / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(source.encode() if isinstance(source, str) else source)


def fixture_repo(output, name, names=()):
    repo = output / name
    repo.mkdir()
    git(repo, "init", "-q")
    put(repo, ".autoreview/config.yaml", json.dumps({
        "artifactChecks": {"javaServletSessionCookieNames": names}
    }) + "\n")
    return repo, commit(repo, "Configure static Java fixture")


def replay(cli, repo, output, base, case):
    head = commit(repo, case)
    report_file = output / "report.json"
    report_file.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report_file],
        cwd=repo,
        env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(NATIVE)),
                 XDG_CACHE_HOME=str(output / "cache")),
        capture_output=True, timeout=45,
    )
    assert report_file.is_file(), run.stderr.decode(errors="replace")
    report = json.loads(report_file.read_bytes())
    assert report["target"]["commits"] == {"head": head, "base": base}, report["target"]
    coverage = report.get("analysisCoverage", [])
    assert run.returncode == (1 if coverage else 0), (run.returncode, run.stderr.decode())
    hits, other_ids = {}, Counter()
    for finding in report["findings"]:
        rule = finding["source"].get("ruleId", "unknown")
        if rule not in NATIVE:
            other_ids[rule] += 1
            continue
        at = finding["location"]
        hits.setdefault(at["path"], {}).setdefault(rule, []).append(at["range"]["startLine"])
    return {
        "base": base,
        "head": head,
        "exact_native_hits": {
            path: {rule: sorted(lines) for rule, lines in rules.items()}
            for path, rules in hits.items()
        },
        "other_finding_counts": other_ids,
        "analysis_coverage": coverage,
    }


def markers(source, rule, annotation):
    marker = re.compile(rf"//\s*{annotation}:\s*{re.escape(rule)}\s*$")
    return [index for index, line in enumerate(source.decode().splitlines(), 1)
            if marker.search(line)]


def pinned_cases(cli, upstream, output):
    evidence, runs = {}, {}
    for rule, (stem, native_ids) in PINS.items():
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, "show", f"{PIN}:{stem}.java")
        assert re.search(rb"\bid:\s*" + rule.encode() + rb"[ \t]*$",
                         definition, re.MULTILINE), stem
        path = f"upstream/{rule}.java"
        evidence[rule] = {
            "upstream_definition": f"{stem}.yaml",
            "upstream_fixture": f"{stem}.java",
            "definition_sha256": digest(definition),
            "fixture_sha256": digest(source),
            "replay_path": path,
            "positive_markers": markers(source, rule, "ruleid"),
            "clean_markers": markers(source, rule, "ok"),
            "mapped_native_ids": native_ids,
        }
        assert evidence[rule]["positive_markers"], rule
        repo, base = fixture_repo(output, f"raw-{rule}")
        put(repo, path, source)
        runs[f"raw-{rule}"] = replay(cli, repo, output, base, f"Exact pin {rule}")
        if rule.startswith("cookie-missing"):
            prefix = ("package audit.pinned;\n"
                      + "".join(f"import {qualified};\n" for qualified in COOKIE_IMPORTS)
                      + "\n").encode()
            bound = prefix + source
            evidence[rule].update(
                prefix_lines=prefix.count(b"\n"),
                prefixed_fixture_sha256=digest(bound),
            )
            for label, names in (("off", ()), ("on", ("cookie",))):
                case = f"bound-{rule}-{label}"
                repo, base = fixture_repo(output, case, names)
                put(repo, path, bound)
                runs[case] = replay(cli, repo, output, base, case)
    return evidence, runs


def authored_cases(cli, output, *, include_spring=False):
    if include_spring:
        from fixtures import SPRING_CORS
        sources = CONTROLS | SPRING_CORS
    else:
        sources = CONTROLS
    controls, runs = {}, {}
    for path, source in sources.items():
        controls[path] = {"sha256": digest(source.encode()), "anchors": {
            line.partition("  // ")[2]: index
            for index, line in enumerate(source.splitlines(), 1) if "  // " in line
        }}
    for label, names, tracking in (
        ("authored-name-off-url-enabled", (), True),
        ("authored-name-on-url-enabled", ("APP_SESSION",), True),
        ("authored-name-on-cookie-only", ("APP_SESSION",), False),
        ("authored-name-wrong-case-no-descriptor", ("app_session",), None),
    ):
        repo, base = fixture_repo(output, label, names)
        for path, source in sources.items():
            put(repo, path, source)
        if tracking is not None:
            second = "    <tracking-mode>URL</tracking-mode>\n" if tracking else ""
            descriptor = SESSION_DESCRIPTOR.format(second=second)
            put(repo, DESCRIPTOR, descriptor)
        runs[label] = replay(cli, repo, output, base, label)
        runs[label]["configured_names"] = list(names)
        runs[label]["descriptor_url_tracking"] = tracking
        if tracking is not None:
            runs[label]["descriptor_sha256"] = digest(descriptor.encode())
    return controls, runs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--candidate-equality", metavar="COMMIT")
    parser.add_argument("--candidate-cors", action="store_true")
    args = parser.parse_args()
    if args.candidate_cors and not args.candidate_equality:
        parser.error("--candidate-cors requires the combined candidate commit")
    with args.cli.open("rb") as stream:
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
    if not args.candidate_equality:
        assert checksum == CLI_SHA256, checksum
    with tempfile.TemporaryDirectory(prefix="autoreview-java-servlet-") as directory:
        output = Path(directory)
        pins, raw = pinned_cases(args.cli, args.upstream, output)
        controls, authored = authored_cases(args.cli, output, include_spring=args.candidate_cors)
    if args.candidate_equality:
        path = pins["eqeq"]["replay_path"]
        assert raw["raw-eqeq"]["exact_native_hits"].get(path, {}).get(EQUALITY) == [8, 13]
        path = "src/main/java/audit/numeric/Equality.java"
        for case, report in authored.items():
            assert report["exact_native_hits"].get(path, {}).get(EQUALITY) == [7, 11, 15], case
        assert all(not item["analysis_coverage"] for item in (raw | authored).values())
    if args.candidate_cors:
        response = "src/main/java/audit/headers/ResponseHeaders.java"
        spring = "src/main/java/audit/headers/SpringCors.java"
        for case, report in authored.items():
            hits = report["exact_native_hits"]
            assert hits.get(response, {}).get(CORS) == [7, 12, 16], (case, hits)
            assert hits.get(spring, {}).get(CORS) == [8, 9], (case, hits)
    result = {"semgrep_pin": PIN, "detector_commit": args.candidate_equality or CHECKPOINT,
              "cli_sha256": checksum,
              "exact_fixture_rule_ids": sorted(NATIVE), "pins": pins,
              "controls": controls, "runs": raw | authored}
    if args.compare:
        before = json.loads(args.compare.read_bytes())
        # Normalize tuples before comparing findings, coverage and commits.
        assert json.loads(json.dumps(result)) == before, "Replay diverged from the exact receipt"
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
