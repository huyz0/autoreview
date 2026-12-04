import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

pin = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
upstream = Path(sys.argv[2]).resolve(strict=True)
cli = Path(sys.argv[1]).resolve()
message_id = "semgrep-config-empty-rule-message"
separator_id = "semgrep-config-missing-pattern-list-separator"
duplicate_id = "semgrep-config-duplicate-rule-id"
duplicate_pattern = "semgrep-config-duplicate-pattern"
missing_languages = "semgrep-config-missing-rule-languages"
missing_message = "semgrep-config-missing-rule-message"


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args], stderr=subprocess.PIPE)


def pinned(name, rule):
    path = f"yaml/semgrep/{name}.test.yaml"
    text = git(upstream, "show", f"{pin}:{path}").decode()
    lines = [i for i, value in enumerate(text.splitlines(), 2) if f"ruleid: {rule}" in value]
    assert lines, f"no positive marker in {path}"
    return path, text, lines


blank_path, blank, blank_lines = pinned("empty-message", "empty-message")
fused_path, fused, fused_lines = pinned("key-indentation", "yaml-key-indentation-check")
id_path, ids, id_lines = pinned("duplicate-id", "duplicate-id")
pattern_path, patterns, pattern_lines = pinned("duplicate-pattern", "duplicate-pattern")
language_path, language_source, language_lines = pinned("missing-language-field", "missing-language-field")
message_path, message_source, message_lines = pinned("missing-message-field", "missing-message-field")
fixed_blank = blank.replace("message: >-\n", "message: >-\n      Check the result of the subprocess call.\n", 1)
fixed_fused = fused.replace("-pattern: |\n        bar", "- pattern: |\n          bar", 1)
assert fixed_blank != blank and fixed_fused != fused
fixed_ids = ids.replace("- id: unchecked-subprocess-call\n",
                       "- id: unchecked-subprocess-call-4\n", 1)
fixed_patterns = patterns.replace("subprocess.call(...)", "subprocess.run(...)", 1)
assert fixed_ids != ids and fixed_patterns != patterns
fixed_languages = language_source.replace("    severity: WARNING", "    languages: [python]\n    severity: WARNING", 1)
fixed_message = message_source.replace("    severity: WARNING", "    message: Review the result.\n    severity: WARNING", 1)
assert fixed_languages != language_source and fixed_message != message_source

cases = [
    ("Pinned blank message", blank_path, blank, (message_id,), {message_id: blank_lines}),
    ("Pinned missing list separator", fused_path, fused, (separator_id,), {separator_id: fused_lines}),
    ("Blank message repaired", blank_path, fixed_blank, (message_id,), {}),
    ("List separator repaired", fused_path, fixed_fused, (separator_id,), {}),
    ("Pinned repeated IDs", id_path, ids, (duplicate_id,), {duplicate_id: id_lines}),
    ("Distinct IDs", id_path, fixed_ids, (duplicate_id,), {}),
    ("Pinned repeated patterns", pattern_path, patterns, (duplicate_pattern,),
     {duplicate_pattern: pattern_lines}),
    ("Distinct patterns", pattern_path, fixed_patterns, (duplicate_pattern,), {}),
    ("Pinned missing languages", language_path, language_source, (missing_languages,),
     {missing_languages: language_lines}),
    ("Declared languages", language_path, fixed_languages, (missing_languages,), {}),
    ("Pinned missing message", message_path, message_source, (missing_message,),
     {missing_message: message_lines}),
    ("Declared message", message_path, fixed_message, (missing_message,), {}),
]

with tempfile.TemporaryDirectory(prefix="semgrep-config-pinned-") as temp:
    directory = Path(temp)
    repo = directory / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.name", "Fixture replay")
    git(repo, "config", "user.email", "fixture@example.invalid")
    git(repo, "commit", "-qm", "Initialize fixture", "--allow-empty")
    base = git(repo, "rev-parse", "HEAD").decode().strip()
    for title, path, source, selected_ids, expected in cases:
        git(repo, "checkout", "--quiet", "--detach", base)
        fixture = repo / path
        fixture.parent.mkdir(parents=True, exist_ok=True)
        fixture.write_text(source)
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", title)
        head = git(repo, "rev-parse", "HEAD").decode().strip()
        report = directory / "report.json"
        run = subprocess.run(
            [str(cli), "diff", "--base", base, "--head", head, "--static-only",
             "--changed-lines", "--aspects", "correctness", "--expected-head", head,
             "--report-json", str(report)],
            cwd=repo, capture_output=True,
            env=dict(os.environ, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(selected_ids),
                     XDG_CACHE_HOME=str(directory / "cache")),
        )
        assert run.returncode == 0 and report.is_file(), f"static replay failed: {title}"
        data = json.loads(report.read_text())
        hits = {}
        for finding in data["findings"]:
            rule = finding["source"].get("ruleId")
            if rule in selected_ids:
                assert finding["location"]["path"] == path
                hits.setdefault(rule, []).append(finding["location"]["range"]["startLine"])
        for lines in hits.values():
            lines.sort()
        assert hits == expected, f"{title}: observed {hits}, expected {expected}"
        print(title, head[:12], hits)
        report.unlink()
