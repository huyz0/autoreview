"""Replay provider credential findings and check that reports omit detected literals."""

import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "azure-flexible-db"))
from replay import PIN, commit, digest, git, write  # noqa: E402

SDK = "go-provider-sdk-literal-credential"
ASSIGNMENT = "provider-literal-credential-assignment"
PIN_IDS = {
    "anthropic-hardcoded-api-key-go": SDK,
    "gemini-hardcoded-api-key-go": SDK,
    "openai-hardcoded-api-key-go": SDK,
    "llm-api-key-in-source-go": ASSIGNMENT,
    "llm-api-key-in-source-javascript": ASSIGNMENT,
    "llm-api-key-in-source-python": ASSIGNMENT,
    "llm-api-key-in-source-ruby": ASSIGNMENT,
}
POSITIONS = {
    "anthropic-hardcoded-api-key-go": ([10], [13, 16]),
    "gemini-hardcoded-api-key-go": ([10], [13, 16]),
    "openai-hardcoded-api-key-go": ([7], [10, 13, 16]),
    "llm-api-key-in-source-go": ([5, 8, 11, 14], [17, 20, 23]),
    "llm-api-key-in-source-javascript": ([2, 5, 8, 11, 14], [17, 20, 23]),
    "llm-api-key-in-source-python": ([4, 7, 10, 13, 16], [19, 22, 25, 28]),
    "llm-api-key-in-source-ruby": ([2, 5, 8, 11], [14, 17, 20]),
}
ANTHROPIC = "github.com/anthropics/anthropic-sdk-go/option"
OPENAI = "github.com/sashabaranov/go-openai"
GOOGLE = "google.golang.org/api/option"
CONTROLS = {
    "anthropic-aliased": (ANTHROPIC, 'sdkopt.WithAPIKey("{key}")', "sk-ant-api03-", SDK),
    "openai-current": ("github.com/openai/openai-go/v3/option", 'sdkopt.WithAPIKey("{key}")', "sk-proj-", SDK),
    "google-standalone-options": (GOOGLE, 'sdkopt.WithAPIKey("{key}")', "AIza", SDK),
    "generic-redaction-overlap": ("", 'apiKey := "{key}"; _ = apiKey', "hf_", ASSIGNMENT),
    "unrelated-import": ("example.com/option", 'sdkopt.WithAPIKey("{key}")', "sk-ant-api03-", None),
    "cross-provider": (ANTHROPIC, 'sdkopt.WithAPIKey("{key}")', "AIza", None),
    "runtime": (OPENAI, 'sdkopt.NewClient(readEnv("OPENAI_KEY"))', "", None),
    "wrong-member": (GOOGLE, 'sdkopt.WithUserAgent("{key}")', "AIza", None),
    "placeholder": (OPENAI, 'sdkopt.NewClient("sk-example")', "", None),
    "shadowed-package": (
        GOOGLE, 'func(sdkopt otherOptions) {{ sdkopt.WithAPIKey("{key}") }}(provided)', "AIza", None
    ),
    "local-var-initializer": ("", 'var material = "{key}"; _ = material', "sk-", ASSIGNMENT),
}

SCRIPT_CONTROLS = {
    "javascript-direct": ("js", "const material = '{key}';", "hf_", True),
    "javascript-template": ("js", "const material = `{key}`;", "hf_", False),
    "javascript-embedded": ("js", 'const material = {{example: "{key}"}};', "hf_", False),
    "python-direct": ("py", "material = ('{key}')", "sk-proj-", True),
    "python-interpolated": ("py", 'material = f"{key}{{runtime}}"', "sk-proj-", False),
    "python-low-diversity": ("py", 'material = "hf_aaaaaaaaaaaaaaaaaaaaaaa"', "", False),
    "ruby-direct": ("rb", 'material = "{key}"', "AIza", True),
    "ruby-interpolated": ("rb", 'material = "{key}#{{runtime}}"', "AIza", False),
}


def stage(repo, upstream):
    pins, controls, expected, protected = {}, {}, {SDK: {}, ASSIGNMENT: {}}, {}
    for upstream_id, native_id in PIN_IDS.items():
        family, language = upstream_id.rsplit("-", 1)
        extension = {"go": "go", "javascript": "js", "python": "py", "ruby": "rb"}[language]
        stem = f"ai/ai-best-practices/{family}/{upstream_id}"
        source = git(upstream, "show", f"{PIN}:{stem}.{extension}")
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        assert re.search(rb"\bid:\s*" + upstream_id.encode() + rb"\s", definition), upstream_id
        lines = source.decode().splitlines()
        positions = tuple(
            [index + 2 for index, line in enumerate(lines) if f"{marker}: {upstream_id}" in line]
            for marker in ("ruleid", "ok")
        )
        assert positions == POSITIONS[upstream_id], (upstream_id, positions)
        path = f"pinned/{family}/main.{extension}"
        write(repo, path, source)
        expected[native_id][path] = positions[0]
        for line in positions[0]:
            values = re.findall(r'"([^"]+)"', lines[line - 1])
            assert len(values) == 1, (upstream_id, line)
            protected[f"{path}:{line}"] = values[0].encode()
        pins[upstream_id] = {
            "definition_sha256": digest(definition),
            "fixture_sha256": digest(source),
            "native_rule_id": native_id,
            "path": path,
            "positive": positions[0],
            "clean": positions[1],
        }

    for name, (import_path, code, prefix, rule) in CONTROLS.items():
        key = prefix + hashlib.sha256(f"fixture-only/{name}".encode()).hexdigest()[:35]
        import_text = f'import sdkopt "{import_path}"\n' if import_path else ""
        body = code.format(key=key)
        path = f"controls/{name}/main.go"
        source = f"package fixture\n{import_text}func example() {{\n    {body}\n}}\n".encode()
        write(repo, path, source)
        line = 3 + bool(import_path)
        controls[name] = {"path": path, "line": line, "rule": rule, "source_sha256": digest(source)}
        if rule:
            expected[rule][path] = [line]
            protected[f"{path}:{line}"] = key.encode()
    for name, (extension, body, prefix, positive) in SCRIPT_CONTROLS.items():
        key = prefix + hashlib.sha256(f"fixture-only/{name}".encode()).hexdigest()[:35]
        path = f"controls/{name}/main.{extension}"
        source = (body.format(key=key) + "\n").encode()
        write(repo, path, source)
        rule = ASSIGNMENT if positive else None
        controls[name] = {"path": path, "line": 1, "rule": rule, "source_sha256": digest(source)}
        if positive:
            expected[rule][path] = [1]
            protected[f"{path}:1"] = key.encode()
    return pins, controls, expected, protected


def replay(cli, repo, base, head, protected):
    path = repo.parent / "report.json"
    env = dict(os.environ, XDG_CACHE_HOME=str(repo.parent / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    result = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", path],
        cwd=repo, env=env, capture_output=True, check=False, timeout=90,
    )
    assert result.returncode in (0, 1) and path.is_file(), (result.returncode, digest(result.stderr))
    report_bytes = path.read_bytes()
    for channel, raw in (("stdout", result.stdout), ("stderr", result.stderr), ("report", report_bytes)):
        leaks = sorted(name for name, secret in protected.items() if secret in raw)
        assert not leaks, (channel, leaks)
    report = json.loads(report_bytes)
    assert report["target"]["commits"] == {"base": base, "head": head}
    coverage = [
        {field: item.get(field) for field in ("analyzer", "rule", "reason", "path")}
        for item in report.get("analysisCoverage", ())
    ]
    allowed_coverage = {
        ("golangci-lint", None, "tool_failed"),
        ("golangci-lint", None, "tool_unavailable"),
        ("call-sequence", "go-project-error-result-unobserved", "typed_go_error_source_unavailable"),
    }
    assert all((item["analyzer"], item["rule"], item["reason"]) in allowed_coverage
               for item in coverage), coverage
    observed = {SDK: defaultdict(list), ASSIGNMENT: defaultdict(list)}
    overlap = defaultdict(list)
    for finding in report["findings"]:
        rule = finding["source"].get("ruleId")
        location = finding["location"]
        path = location["path"]
        line = location["range"]["startLine"]
        if rule in observed:
            assert finding.get("relatedLocations"), (rule, path, line)
            observed[rule][path].append(line)
        if rule == "go-hardcoded-credential" and f"{path}:{line}" in protected:
            overlap[path].append(line)
    assert overlap, "No overlap with the existing name-based credential rule"
    return {rule: {path: sorted(lines) for path, lines in paths.items()}
            for rule, paths in observed.items()}, dict(overlap), coverage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-provider-credentials-") as directory:
        repo = Path(directory) / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        write(repo, ".autoreview/config.yaml", b'{"artifactChecks":{"gitleaks":false}}\n')
        base = commit(repo, "Configure native-only replay")
        pins, controls, expected, protected = stage(repo, args.upstream.resolve())
        head = commit(repo, "Stage pinned and offline controls")
        observed, overlap, coverage = replay(args.cli.resolve(), repo, base, head, protected)
        assert expected == observed, (expected, observed)
    receipt = {
        "upstream_commit": PIN,
        "pinned_cases": pins,
        "controls": controls,
        "observed": observed,
        "redacted_existing_rule_overlap": overlap,
        "redacted_channels": ["stdout", "stderr", "report"],
        "unrelated_analysis_coverage": coverage,
    }
    args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(f"Verified {len(pins)} pinned mappings and {len(controls)} controls with credential redaction")


if __name__ == "__main__":
    main()
