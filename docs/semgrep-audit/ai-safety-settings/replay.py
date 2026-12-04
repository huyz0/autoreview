"""Replay scoped SDK safety-setting requirements over pinned and independent sources."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "azure-flexible-db"))
from replay import PIN, commit, git, write  # noqa: E402

PROVIDERS = {
    "cohere": ("cohere-missing-safety-mode", "cohere-safety-mode-required", "command-a-03-2025"),
    "gemini": ("gemini-missing-safety-settings", "gemini-safety-settings-required", "gemini-pro"),
    "mistral": ("mistral-missing-safe-prompt", "mistral-safe-prompt-required", "mistral-large-latest"),
}
SETTINGS = {
    "claude-settings-env-url-override": (
        "claude-code-unapproved-provider-endpoint",
        "adapted/.claude/settings.json",
        [3, 6, 9], [12, 15, 18], [9],
    ),
    "ide-settings-executable-path": (
        "vscode-unapproved-relative-executable",
        "adapted/.vscode/settings.json",
        [3, 6, 9, 12, 15, 18], [21, 24, 27, 30, 33], [9, 15],
    ),
}
MARKERS = {
    ("cohere", "js"): ([6], [12]),
    ("cohere", "py"): ([6], [12, 19]),
    ("gemini", "js"): ([8], [13]),
    ("gemini", "py"): ([6], [9]),
    ("mistral", "js"): ([6], [12]),
    ("mistral", "py"): ([6], [12]),
}
CONTROLS = {
    "selected/cohere/chat.ts": (
        'import { CohereClientV2 as Client } from "cohere-ai";\n'
        'const client = new Client({ token: process.env.COHERE_API_KEY });\n'
        'client.chat({ model: "command-a-03-2025", messages });\n'
        'client.chat({ model: "other-model", messages });\n'
        'client.chat({ model: "command-a-03-2025", ...options });\n'
        'function unrelated(client) { client.chat({ model: "command-a-03-2025", messages }); }\n',
        "cohere", [3],
    ),
    "selected/cohere/options.py": (
        'from cohere import ClientV2\n'
        'client = ClientV2(api_key=read_secret())\n'
        'client.chat(model="command-a-03-2025", messages=messages)\n'
        'client.chat(model=deployment_model, messages=messages)\n'
        'client.chat(model="command-a-03-2025", **runtime_options)\n'
        'custom = ClientV2(base_url=internal_url)\n'
        'custom.chat(model="command-a-03-2025", messages=messages)\n',
        "cohere", [3],
    ),
    "outside/cohere/excluded.py": (
        'import cohere\nclient = cohere.ClientV2()\n'
        'client.chat(model="command-a-03-2025", messages=messages)\n',
        "cohere", [],
    ),
    "selected/gemini/current.mjs": (
        'import { GoogleGenAI } from "@google/genai";\n'
        'const client = new GoogleGenAI({ apiKey: process.env.GOOGLE_API_KEY });\n'
        'client.models.generateContent({ model: "gemini-pro", contents });\n'
        'client.models.generateContent({ model: "gemini-pro", contents, config: { safetySettings: settings } });\n'
        'client.models.generateContent({ model: "gemini-pro", contents, config: runtimeConfig });\n'
        'client.models.generateContent({ model: "gemini-pro", contents, config: { cachedContent: cache } });\n'
        'client.models.generateContent({ model: "gemini-pro", contents, config: { httpOptions: transport } });\n',
        "gemini", [3],
    ),
    "selected/gemini/legacy.js": (
        'import { GoogleGenerativeAI } from "@google/generative-ai";\n'
        'const client = new GoogleGenerativeAI(process.env.GOOGLE_API_KEY);\n'
        'const model = client.getGenerativeModel({ model: "gemini-pro", safetySettings: settings });\n'
        'model.generateContent({ contents });\n',
        "gemini", [],
    ),
    "selected/gemini/legacy.py": (
        'from google.generativeai import GenerativeModel\n'
        'model = GenerativeModel(model_name="gemini-pro", safety_settings=approved)\n'
        'model.generate_content(prompt)\n'
        'other = GenerativeModel(model_name="different-model")\n'
        'other.generate_content(prompt)\n',
        "gemini", [],
    ),
    "selected/gemini/current.py": (
        'from google import genai\n'
        'client = genai.Client()\n'
        'client.models.generate_content(model="gemini-pro", contents=prompt)\n'
        'client.models.generate_content(model="gemini-pro", contents=prompt, config={"safety_settings": approved})\n'
        'client.models.generate_content(model="gemini-pro", contents=prompt, config=config)\n',
        "gemini", [3],
    ),
    "selected/mistral/alternate.js": (
        'import { Mistral } from "@mistralai/mistralai";\n'
        'const custom = new Mistral({ serverURL: customEndpoint });\n'
        'custom.chat.complete({ model: "mistral-large-latest", messages });\n'
        'const client = new Mistral();\n'
        'client.chat.complete({ model: "mistral-large-latest", messages });\n'
        'client.chat.complete({ model: "mistral-large-latest", messages, safePrompt: supplied });\n',
        "mistral", [5],
    ),
    "selected/mistral/async.py": (
        'from mistralai import Mistral\n'
        'client = Mistral()\n'
        'async def send():\n'
        '    await client.chat.complete_async(model="mistral-large-latest", messages=messages)\n'
        '    await client.chat.complete_async(model="mistral-large-latest", messages=messages, safe_prompt=True)\n',
        "mistral", [4],
    ),
}

SETTINGS_CONTROLS = {
    "selected/approved/.claude/settings.json": (
        '{"env":{"ANTHROPIC_BASE_URL":"https://approved.example.test/v1"}}\n',
        "claude-code-unapproved-provider-endpoint", [],
    ),
    "selected/duplicate/.claude/settings.json": (
        '{"env":{"OPENAI_BASE_URL":"https://unapproved.example.test/v1",'
        '"OPENAI_BASE_URL":"https://approved.example.test/v1"}}\n',
        "claude-code-unapproved-provider-endpoint", [],
    ),
    "selected/unapproved/.claude/settings.local.json": (
        '{"env":{"OPENAI_BASE_URL":"https://approved.example.test/v1/unapproved"}}\n',
        "claude-code-unapproved-provider-endpoint", [1],
    ),
    "outside/.claude/settings.json": (
        '{"env":{"ANTHROPIC_BASE_URL":"https://unapproved.example.test/v1"}}\n',
        "claude-code-unapproved-provider-endpoint", [],
    ),
    "selected/approved/.vscode/settings.json": (
        '{"python.defaultInterpreterPath":"./toolchain/python"}\n',
        "vscode-unapproved-relative-executable", [],
    ),
    "selected/unapproved/.vscode/settings.json": (
        '{\n'
        '  // This setting is read by VS Code.\n'
        '  "eslint.runtime": "${workspaceFolder}/tools/node",\n'
        '  "python.defaultInterpreterPath": "/usr/bin/python3",\n'
        '  "unknown.executablePath": "./ignored"\n'
        '}\n',
        "vscode-unapproved-relative-executable", [3],
    ),
    "selected/relative/.vscode/settings.json": (
        '{\n'
        '  "php.validate.executablePath": "./tools/php",\n'
        '  "python.defaultInterpreterPath": "./tools/python",\n'
        '  "terminal.integrated.shell.linux": "./tools/shell"\n'
        '}\n',
        "vscode-unapproved-relative-executable", [2, 3, 4],
    ),
    "outside/.vscode/settings.json": (
        '{"eslint.runtime":"./tools/node"}\n',
        "vscode-unapproved-relative-executable", [],
    ),
}


def expected_by_path(repo, upstream):
    pins = {}
    expected = {}
    for (provider, extension), (positive, clean) in MARKERS.items():
        family, rule, _ = PROVIDERS[provider]
        language = "javascript" if extension == "js" else "python"
        upstream_id = f"{family}-{language}"
        stem = f"ai/ai-best-practices/{family}/{upstream_id}"
        fixture = git(upstream, "show", f"{PIN}:{stem}.{extension}")
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        assert f"id: {upstream_id}".encode() in definition, upstream_id
        lines = fixture.decode().splitlines()
        observed = tuple(
            [i + 2 for i, line in enumerate(lines) if f"{marker}: {upstream_id}" in line]
            for marker in ("ruleid", "ok")
        )
        assert observed == (positive, clean), (upstream_id, observed)
        path = f"pins/{provider}/request.{extension}"
        write(repo, path, fixture)
        pins[path] = {"id": upstream_id, "positive": positive, "clean": clean,
                      "source_sha256": hashlib.sha256(fixture).hexdigest(),
                      "definition_sha256": hashlib.sha256(definition).hexdigest()}
        expected[path] = {rule: positive}
    controls = {}
    for path, (source, provider, positive) in CONTROLS.items():
        content = source.encode()
        write(repo, path, content)
        controls[path] = {"source_sha256": hashlib.sha256(content).hexdigest(), "positive": positive}
        if positive:
            expected[path] = {PROVIDERS[provider][1]: positive}
    for family, (rule, adapted_path, positive, clean, hits) in SETTINGS.items():
        upstream_id = f"{family}-generic"
        stem = f"ai/ai-best-practices/{family}/{family}"
        definition = git(upstream, "show", f"{PIN}:{stem}.yaml")
        fixture = git(upstream, "show", f"{PIN}:{stem}.settings.json")
        lines = fixture.decode().splitlines()
        markers = tuple(
            [i + 2 for i, line in enumerate(lines) if f"{marker}: {upstream_id}" in line]
            for marker in ("ruleid", "ok")
        )
        assert markers == (positive, clean), (upstream_id, markers)
        assert f"id: {upstream_id}".encode() in definition, upstream_id
        raw_path = f"raw/{family}.settings.json"
        write(repo, raw_path, fixture)
        if rule == "claude-code-unapproved-provider-endpoint":
            adapted = ("\n".join("" if line.lstrip().startswith("//") else line for line in lines) + "\n").encode()
        else:
            adapted = fixture
        write(repo, adapted_path, adapted)
        expected[adapted_path] = {rule: hits}
        pins[raw_path] = {
            "id": upstream_id, "positive": positive, "clean": clean,
            "source_sha256": hashlib.sha256(fixture).hexdigest(),
            "definition_sha256": hashlib.sha256(definition).hexdigest(),
            "adapted_path": adapted_path, "adapted_positive": hits,
            "adapted_expected_unmatched": (
                {3: "Top-level setting is not a Claude environment variable",
                 6: "Top-level setting is not a Claude environment variable"}
                if rule == "claude-code-unapproved-provider-endpoint"
                else {3: "Later absolute PHP setting overrides this value",
                      6: "Later absolute Python setting overrides this value",
                      12: "Later absolute shell setting overrides this value",
                      18: "Not a recognized ESLint executable setting"}
            ),
            "adapted_sha256": hashlib.sha256(adapted).hexdigest(),
        }
    for path, (source, rule, positive) in SETTINGS_CONTROLS.items():
        content = source.encode()
        write(repo, path, content)
        controls[path] = {"source_sha256": hashlib.sha256(content).hexdigest(), "positive": positive}
        if positive:
            expected[path] = {rule: positive}
    return pins, controls, expected


def observe(cli, repo, base, head, label):
    report = repo.parent / f"{label}.json"
    env = dict(os.environ, XDG_CACHE_HOME=str(repo.parent / "cache"))
    env.pop("AUTOREVIEW_FIXTURE_RULE_IDS", None)
    run = subprocess.run(
        [cli, "diff", "--base", base, "--head", head, "--expected-head", head,
         "--static-only", "--report-json", report],
        cwd=repo, env=env, capture_output=True, timeout=90,
    )
    assert report.is_file() and run.returncode in (0, 1), (label, run.returncode, run.stderr.decode())
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}, label
    rules = {rule for _, rule, _ in PROVIDERS.values()} | {record[0] for record in SETTINGS.values()}
    issues = data.get("analysisCoverage", [])
    assert not any(issue.get("rule") in rules for issue in issues), (label, issues)
    observed = {}
    for item in data["findings"]:
        rule = item["source"].get("ruleId")
        if rule in rules:
            site = item["location"]
            observed.setdefault(site["path"], {}).setdefault(rule, []).append(site["range"]["startLine"])
    return observed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-sdk-safety-") as directory:
        repo = Path(directory) / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Initialize replay")
        pins, controls, expected = expected_by_path(repo, args.upstream.resolve())
        off = commit(repo, "Stage pinned and independent examples")
        off_observed = observe(args.cli.resolve(), repo, base, off, "off")
        assert off_observed == {}, off_observed
        scopes = [
            {"paths": [f"pins/{provider}/**", f"selected/{provider}/**"],
             "provider": provider, "models": [model]}
            for provider, (_, _, model) in PROVIDERS.items()
        ]
        config = {"artifactChecks": {
            "aiSafetySettingScopes": scopes,
            "claudeProviderEndpoints": [{
                "paths": ["adapted/**", "selected/**"],
                "allowedEndpoints": ["https://approved.example.test/v1"],
            }],
            "ideRelativeExecutables": [{
                "paths": ["adapted/**", "selected/**"], "approvedPaths": ["./toolchain/python"],
            }],
        }}
        write(repo, ".autoreview/config.yaml", (json.dumps(config) + "\n").encode())
        on = commit(repo, "Configure SDK safety policy")
        on_observed = observe(args.cli.resolve(), repo, base, on, "on")
        assert on_observed == expected, (on_observed, expected)
    receipt = {"upstream_commit": PIN, "pinned": pins, "controls": controls,
               "policy_off": off_observed, "policy_on": on_observed}
    args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(f"Verified {len(pins)} pinned SDK and toolchain mappings and {len(controls)} independent controls")


if __name__ == "__main__":
    main()
