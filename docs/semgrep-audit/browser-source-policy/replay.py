"""Replay path-scoped browser dialog, JSX prop spread, and indexing policies."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
DIALOG = "browser-native-dialog-disallowed"
JSX = "jsx-prop-spread-disallowed"
ROBOTS = "html-noindex-on-indexable-page"
DEBUGGER = "javascript-debugger-statement"
SETTINGS = {DIALOG: "browserNoNativeDialogPaths", JSX: "jsxNoPropSpreadPaths",
            ROBOTS: "htmlIndexablePaths"}
FIXTURES = {
    "javascript/lang/best-practice/leftover_debugging.js": {
        "javascript-alert": DIALOG,
        "javascript-confirm": DIALOG,
        "javascript-prompt": DIALOG,
        "javascript-debugger": DEBUGGER,
    },
    "typescript/react/best-practice/react-props-spreading.jsx": {"react-props-spreading": JSX},
    "typescript/react/best-practice/react-props-spreading.tsx": {"react-props-spreading": JSX},
    "html/best-practice/robots-denied.html": {"robots-denied": ROBOTS},
}
CONTROLS = {
    "dialog.ts": (
        'window.alert("message");\n'
        'globalThis.confirm("continue");\n'
        'self["prompt"]("input", "default");\n'
        'const browser = window;\n'
        'browser.alert();\n'
        'app.alert("message");\n'
        'declare const args: [string];\n'
        'window.alert(...args);\n'
        'window.alert("a", "b");\n'
        'function custom(window: Service, prompt: Service) {\n'
        '  window.alert("message");\n'
        '  prompt("input");\n'
        '}\n',
        DIALOG, (1, 2, 3, 5),
    ),
    "overrides.js": (
        'window.alert = customDialog;\n'
        'window.alert("application dialog");\n'
        'Object.defineProperty(window, "prompt", {value: customDialog});\n'
        'prompt("application dialog");\n'
        'with (overlay) { confirm("overlay dialog"); }\n',
        DIALOG, (),
    ),
    "props.tsx": (
        'const first = <Panel {...props}>Text</Panel>;\n'
        'const second = <input {...otherProps} />;\n'
        'const explicit = <Panel options={{ ...options }}>{[...children]}</Panel>;\n'
        'const object = { ...data };\n',
        JSX, (1, 2),
    ),
    "robots.html": (
        '<!doctype html>\n<html><head>\n'
        '<meta NAME="ROBOTS" CONTENT="NoIndex, follow">\n'
        '<meta name=robots content=none>\n'
        '<meta name=robots content="index, nofollow">\n'
        '<meta name=robots content="max-snippet: noindex">\n'
        '<meta name=googlebot content=noindex>\n'
        '<template><meta name=robots content=noindex></template>\n'
        '</head><body><meta name=robots content=noindex></body></html>\n',
        ROBOTS, (3, 4),
    ),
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


def digest(source):
    return hashlib.sha256(source).hexdigest()


def observe(cli, repo, report, base, head):
    report.unlink(missing_ok=True)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report], cwd=repo, capture_output=True,
    )
    assert report.is_file(), run.stderr.decode()
    data = json.loads(report.read_bytes())
    coverage = data.get("analysisCoverage", [])
    assert data["target"]["commits"]["head"] == head
    assert run.returncode == 0 or (run.returncode == 1 and coverage), run.stderr.decode()
    assert not any(issue.get("rule") in SETTINGS for issue in coverage), coverage
    actual = []
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule not in {*SETTINGS, DEBUGGER}:
            continue
        site = finding["location"]
        if rule == DIALOG:
            assert re.fullmatch(r"Native browser (alert|confirm|prompt) dialog", site["snippet"]), site
        actual.append((rule, site["path"], site["range"]["startLine"]))
    return sorted(actual)


def replay(cli, upstream, directory):
    repo = directory / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    base = commit(repo, "Empty browser policy replay baseline")
    for name in ("pinned", "ui", "outside", ".autoreview"):
        (repo / name).mkdir()
    expected = []
    receipts = []
    for upstream_path, mappings in FIXTURES.items():
        source = git(upstream, "show", f"{PIN}:{upstream_path}")
        fixture = Path(upstream_path)
        definition_path = fixture.with_suffix(".yaml")
        definition = git(upstream, "show", f"{PIN}:{definition_path}")
        path = f"pinned/{fixture.name}"
        (repo / path).write_bytes(source)
        markers = []
        for line, text in enumerate(source.decode().splitlines(), 1):
            tag = re.fullmatch(r"\s*(?://|<!--)\s*(ruleid|ok):\s*([\w-]+)\s*(?:-->)?\s*", text)
            if tag:
                kind, upstream_rule = tag.groups()
                assert re.search(rf"^\s*- id: {upstream_rule}\s*$", definition.decode(), re.MULTILINE)
                markers.append((kind, upstream_rule, line + 1))
                if kind == "ruleid":
                    expected.append((mappings[upstream_rule], path, line + 1))
        receipts.append({"path": upstream_path, "definition_sha256": digest(definition),
                         "fixture_sha256": digest(source), "markers": markers})
    for name, (source, rule, lines) in CONTROLS.items():
        for scope in ("ui", "outside"):
            (repo / scope / name).write_text(source)
        expected.extend((rule, f"ui/{name}", line) for line in lines)

    state_findings = {}
    modes = {"off": (), "dialogs": (DIALOG,), "jsx": (JSX,), "indexing": (ROBOTS,),
             "all": tuple(SETTINGS)}
    for mode, enabled in modes.items():
        if enabled:
            policy = "".join(f"  {SETTINGS[rule]}: ['pinned/*', 'ui/*']\n" for rule in enabled)
            (repo / ".autoreview/config.yaml").write_text(f"artifactChecks:\n{policy}")
        head = commit(repo, f"Browser source policies {mode}")
        found = observe(cli, repo, directory / "report.json", base, head)
        wanted = sorted(item for item in expected if item[0] in (*enabled, DEBUGGER))
        assert found == wanted, {"mode": mode, "wanted": wanted, "actual": found}
        state_findings[mode] = found
    return {"upstream_pin": PIN, "cli_sha256": digest(cli.read_bytes()),
            "fixtures": receipts, "findings": state_findings,
            "controls_sha256": {name: digest(source.encode()) for name, (source, _, _) in CONTROLS.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="browser-source-policy-replay-") as temp:
        evidence = replay(args.cli.resolve(), args.upstream.resolve(), Path(temp))
    output = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(output)
    else:
        print(output, end="")


if __name__ == "__main__":
    main()
