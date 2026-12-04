"""Static exact-ID replay for pinned Django exemption and output-trust rules."""

import argparse
import ast
from collections import Counter
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from fixtures import SOURCES, content


PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DETECTOR = "474e7aa0d627b446f0cfdad49def653c3e177052"
CLI_SHA = "f7c2d2f49c4a3e52ad741d419e592dd31880f1d8da54313ae043c6cac6f3b5d2"
DEFINITIONS = {
    "no-csrf-exempt": "security/audit/csrf-exempt",
    "class-extends-safestring": "security/audit/xss/class-extends-safestring",
    "filter-with-is-safe": "security/audit/xss/filter-with-is-safe",
    "html-magic-method": "security/audit/xss/html-magic-method",
    "html-safe": "security/audit/xss/html-safe",
}
MARK_SAFE = "python-django-mark-safe-dynamic-html"
FORM_TOKEN = "django-template-post-form-without-csrf-token"
COMPARATORS = {
    MARK_SAFE,
    FORM_TOKEN,
    "python-django-request-to-html-response",
    "python-django-dynamic-format-html",
}


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        check=True, capture_output=True, timeout=15,
    ).stdout


def put(repo, relative, source):
    path = repo / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(source.encode() if isinstance(source, str) else source)


def commit(repo, note):
    git(repo, "add", "--all")
    git(repo, "commit", "--allow-empty", "-qm", note)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def stage_pins(repo, upstream):
    records = {}
    for rule, suffix in DEFINITIONS.items():
        stem = f"python/django/{suffix}"
        yaml = git(upstream, "show", f"{PIN}:{stem}.yaml")
        raw = git(upstream, "show", f"{PIN}:{stem}.py")
        assert re.findall(rb"^\s*- id: (.+)$", yaml, re.MULTILINE) == [rule.encode()]
        ast.parse(raw, filename=f"{stem}.py")
        path = f"pinned/{Path(stem).name}.py"
        put(repo, path, raw)
        anchors = {"ruleid": [], "ok": []}
        pattern = re.compile(rf"\s*#\s*(ruleid|ok):\s*{re.escape(rule)}\s*")
        for index, line in enumerate(raw.decode().splitlines(), 1):
            if match := pattern.fullmatch(line):
                anchors[match[1]].append(index + 1)
        assert anchors["ruleid"], stem
        records[rule] = {
            "upstream_definition": f"{stem}.yaml",
            "upstream_source": f"{stem}.py",
            "definition_sha256": sha256(yaml).hexdigest(),
            "source_sha256": sha256(raw).hexdigest(),
            "fixture_path": path,
            "anchors": anchors,
        }
    return records


def stage_controls(repo):
    records = {}
    for path in SOURCES:
        text = content(path)
        if path.endswith(".py"):
            ast.parse(text, filename=path)
        put(repo, path, text)
        anchors = {}
        for index, line in enumerate(text.splitlines(), 1):
            note = line.partition("  # ")[2]
            template_note = line.partition("{# ")[2].removesuffix(" #}")
            if note or template_note:
                anchors[str(index)] = note or template_note
        records[path] = {"sha256": sha256(text.encode()).hexdigest(), "anchors": anchors}
    return records


def scan(cli, repo, output, base, head):
    report = output / "report.json"
    process = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=repo, capture_output=True, timeout=80,
        env=dict(
            os.environ,
            XDG_CACHE_HOME=str(output / "cache"),
            AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(COMPARATORS)),
        ),
    )
    assert report.is_file(), process.stderr.decode()
    result = json.loads(report.read_bytes())
    assert result["target"]["commits"] == {"head": head, "base": base}
    coverage = result.get("analysisCoverage", [])
    assert process.returncode == 0 or (process.returncode == 1 and coverage), process.stderr.decode()
    findings = sorted([
        [item["source"].get("ruleId", ""), item["location"]["path"],
         item["location"]["range"]["startLine"]]
        for item in result["findings"]
    ])
    return {
        "fixture_head": head,
        "exact_comparators": [hit for hit in findings if hit[0] in COMPARATORS],
        "other_findings": [hit for hit in findings if hit[0] not in COMPARATORS],
        "counts": dict(sorted(Counter(hit[0] for hit in findings).items())),
        "analysis_coverage": coverage,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--compare-baseline", type=Path)
    args = parser.parse_args()
    with args.cli.open("rb") as binary:
        digest = file_digest(binary, "sha256").hexdigest()
    assert digest == CLI_SHA, digest
    with tempfile.TemporaryDirectory(prefix="autoreview-django-trust-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        put(repo, "requirements.txt", "Django==5.2\n")
        base = commit(repo, "Django 5.2 fixture dependency")
        pins = stage_pins(repo, args.upstream)
        controls = stage_controls(repo)
        head = commit(repo, "Pinned and proved Django context fixtures")
        scan_result = scan(args.cli, repo, output, base, head)
    result = {"detector_commit": DETECTOR, "cli_sha256": digest, "semgrep_pin": PIN,
              "pinned": pins, "controls": controls, "scan": scan_result}
    wanted = next(int(line) for line, value in controls["controls/native_mark_safe.py"]["anchors"].items()
                  if value == "native mark_safe comparator")
    assert [MARK_SAFE, "controls/native_mark_safe.py", wanted] in scan_result["exact_comparators"]
    form_report = [hit for hit in scan_result["exact_comparators"] if hit[0] == FORM_TOKEN]
    assert form_report == [[FORM_TOKEN, "controls/templates/csrf_policy.html", 5]], form_report
    if args.compare_baseline:
        prior = json.loads(args.compare_baseline.read_bytes())
        for key in ("detector_commit", "cli_sha256", "semgrep_pin", "pinned", "controls"):
            assert prior[key] == result[key], key
        for key in ("exact_comparators", "other_findings", "counts", "analysis_coverage"):
            assert prior["scan"][key] == scan_result[key], key
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
