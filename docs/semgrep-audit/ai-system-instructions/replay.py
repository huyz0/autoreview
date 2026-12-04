"""Static-only replay of pinned Anthropic and Gemini system instruction options."""

import argparse
import ast
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ARCHIVE = "0de360f4d1dfd4944232a13b7468ef44e3efd4df"
ARCHIVE_HASH = "2f5c2af021485baa9cabf8300c560e4d0ce2dd4f8e24e6d6a326d8e7cfae8d60"
BUDGET = "anthropic-messages-missing-max-tokens"
ATTRIBUTION = "anthropic-messages-user-id-required"
LOOP = "python-ai-sdk-call-in-loop-without-exit"
IDS = {BUDGET, ATTRIBUTION, LOOP}
ANTHROPIC_SYSTEM = "anthropic-messages-system-instruction-required"
GEMINI_SYSTEM = "gemini-system-instruction-required"
SYSTEM_IDS = {ANTHROPIC_SYSTEM, GEMINI_SYSTEM}
SYSTEM_EXPECTED = {
    ANTHROPIC_SYSTEM: {
        "pins/anthropic-missing-system-prompt-javascript.js": [7],
        "pins/anthropic-missing-system-prompt-python.py": [6],
        "selected/anthropic.js": [11, 13, 14, 16],
        "selected/anthropic_requests.py": [9, 11, 12, 16],
    },
    GEMINI_SYSTEM: {
        "selected/gemini_legacy.js": [10, 12],
        "selected/gemini_legacy.py": [7, 13],
        "selected/gemini_modern.js": [9, 11, 12],
        "selected/gemini_modern.py": [11, 13, 14, 23],
    },
}

SOURCES = {
    "selected/anthropic.js": """import Anthropic from "@anthropic-ai/sdk";

const client = new Anthropic();
const model = "claude-sonnet-4-5-20250929";
const system = "Return a concise inventory summary.";
const messages = [{ role: "user", content: "Summarize the shelf labels." }];
const base = { model, max_tokens: 120, messages };
const withInstruction = { ...base, system };

export async function summarized() {
  await client.messages.create({ model, max_tokens: 120, messages });
  await client.messages.create({ model, max_tokens: 120, messages, system });
  await client.messages.create({ model, max_tokens: 120, messages, system: "" });
  await client.messages.create({ model, max_tokens: 120, messages, system: [] });
  await client.messages.create(withInstruction);
  await client.messages.create({ ...withInstruction, system: "" });
}

export async function unresolved(extra) {
  await client.messages.create({ ...withInstruction, ...extra });
}

export async function lookalike(client) {
  await client.messages.create({ model, max_tokens: 120, messages });
}
""",
    "selected/anthropic_requests.py": """from anthropic import Anthropic, AsyncAnthropic

SYSTEM = "Return a concise inventory summary."
MODEL = "claude-sonnet-4-5-20250929"
MESSAGES = [{"role": "user", "content": "Summarize the shelf labels."}]

def summarize():
    client = Anthropic()
    client.messages.create(model=MODEL, max_tokens=120, messages=MESSAGES)
    client.messages.create(model=MODEL, max_tokens=120, messages=MESSAGES, system=SYSTEM)
    client.messages.create(model=MODEL, max_tokens=120, messages=MESSAGES, system="")
    client.messages.create(model=MODEL, max_tokens=120, messages=MESSAGES, system=[])
    params = {"model": MODEL, "max_tokens": 120, "messages": MESSAGES, "system": SYSTEM}
    client.messages.create(**params)
    no_instruction = {"model": MODEL, "max_tokens": 120, "messages": MESSAGES}
    client.messages.create(**no_instruction)

async def async_summary(extra):
    client = AsyncAnthropic()
    await client.messages.create(model=MODEL, max_tokens=120, messages=MESSAGES, **extra)

def lookalike(client):
    client.messages.create(model=MODEL, max_tokens=120, messages=MESSAGES)
""",
    "selected/gemini_legacy.js": """import { GoogleGenerativeAI as Legacy } from "@google/generative-ai";

const genAI = new Legacy(process.env.GEMINI_API_KEY);
const prompt = "Describe the exhibit label in one sentence.";
const model = "gemini-2.0-flash";
const stable = { model, systemInstruction: prompt };
const transport = { apiVersion: "v1beta" };

export async function summaries(extra) {
  await genAI.getGenerativeModel({ model }, transport).generateContent("Exhibit label");
  await genAI.getGenerativeModel(stable).generateContent("Exhibit label");
  await genAI.getGenerativeModel({ model, systemInstruction: "" }).generateContent("Exhibit label");
  await genAI.getGenerativeModel({ ...stable, ...extra }).generateContent("Exhibit label");
}

export function unrelated(genAI) {
  return genAI.getGenerativeModel({ model });
}
""",
    "selected/gemini_legacy.py": """import google.generativeai as legacy

MODEL = "gemini-2.0-flash"
SYSTEM = "Describe the exhibit label in one sentence."

def summarize():
    missing = legacy.GenerativeModel(MODEL)
    missing.generate_content("Exhibit label")
    explicit = legacy.GenerativeModel(MODEL, system_instruction=SYSTEM)
    explicit.generate_content("Exhibit label")
    positional = legacy.GenerativeModel(MODEL, None, None, None, None, SYSTEM)
    positional.generate_content("Exhibit label")
    empty = legacy.GenerativeModel(MODEL, system_instruction="")
    empty.generate_content("Exhibit label")
    config = {"model_name": MODEL, "system_instruction": SYSTEM}
    inherited = legacy.GenerativeModel(**config)
    inherited.generate_content("Exhibit label")

def cached(remote_cache):
    model = legacy.GenerativeModel.from_cached_content(remote_cache)
    return model.generate_content("Exhibit label")
""",
    "selected/gemini_modern.js": """import { GoogleGenAI } from "@google/genai";

const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });
const model = "gemini-2.5-flash";
const contents = "Exhibit label";
const configured = { systemInstruction: "Use one sentence." };

export async function selected(extra) {
  await ai.models.generateContent({ model, contents });
  await ai.models.generateContent({ model, contents, config: configured });
  await ai.models.generateContent({ model, contents, config: {} });
  await ai.models.generateContent({ model, contents, config: { systemInstruction: "" } });
  await ai.models.generateContent({ model, contents, config: { ...configured, ...extra } });
  await ai.models.generateContent({ model, contents, config: { cachedContent: "cachedContents/catalog" } });
  const chat = ai.chats.create({ model, config: configured });
  await chat.sendMessage({ message: contents });
  await chat.sendMessage({ message: contents, config: {} });
}
""",
    "selected/gemini_modern.py": """from google import genai
from google.genai import types

MODEL = "gemini-2.5-flash"
CONTENTS = "Exhibit label"
SYSTEM = "Use one sentence."

def selected(extra):
    client = genai.Client()
    configured = types.GenerateContentConfig(system_instruction=SYSTEM)
    client.models.generate_content(model=MODEL, contents=CONTENTS)
    client.models.generate_content(model=MODEL, contents=CONTENTS, config=configured)
    client.models.generate_content(model=MODEL, contents=CONTENTS, config={})
    client.models.generate_content(model=MODEL, contents=CONTENTS, config={"system_instruction": ""})
    client.models.generate_content(model=MODEL, contents=CONTENTS, config=extra)
    client.models.generate_content(model=MODEL, contents=CONTENTS, config={"cached_content": "cachedContents/catalog"})
    chat = client.chats.create(model=MODEL, config=configured)
    chat.send_message(CONTENTS)
    chat.send_message(CONTENTS, config={})

async def asynchronous():
    client = genai.Client()
    return await client.aio.models.generate_content(model=MODEL, contents=CONTENTS)
""",
    "utility/simple.py": """from anthropic import Anthropic

def greet():
    client = Anthropic()
    return client.messages.create(model="claude-sonnet-4-5-20250929", max_tokens=32, messages=[{"role": "user", "content": "Hello"}])
""",
    "utility/simple.mjs": """import { GoogleGenAI } from "@google/genai";

export async function greet() {
  const sdk = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });
  return await sdk.models.generateContent({ model: "gemini-2.5-flash", contents: "Hello" });
}
""",
    "policy-probe/anthropic.js": """import Anthropic from "@anthropic-ai/sdk";
const client = new Anthropic();
export async function attributedScope() {
  await client.messages.create({ model: "claude-sonnet-4-5-20250929", max_tokens: 32, system: "Use one sentence.", messages: [] });
}
""",
    "policy-probe/anthropic_requests.py": """from anthropic import Anthropic

def attributed_scope():
    client = Anthropic()
    return client.messages.create(model="claude-sonnet-4-5-20250929", max_tokens=32, system="Use one sentence.", messages=[])
""",
    "comparators/budget.py": """from anthropic import Anthropic

def request():
    client = Anthropic()
    return client.messages.create(model="claude-sonnet-4-5-20250929", system="Use one sentence.", messages=[])
""",
    "comparators/loops.py": """import google.generativeai as legacy
from google import genai

def legacy_repeated():
    model = legacy.GenerativeModel("gemini-2.0-flash", system_instruction="Use one sentence.")
    while True:
        model.generate_content("Exhibit label")

def modern_repeated():
    client = genai.Client()
    while True:
        client.models.generate_content(model="gemini-2.5-flash", contents="Exhibit label")
""",
}

POLICY = {"artifactChecks": {"aiSdkAttribution": [
    {"paths": ["policy-probe/*.js", "policy-probe/*.py"], "checks": ["anthropicMessagesUserId"]},
]}}
EXPECTED = {BUDGET: {"comparators/budget.py": [5]}, LOOP: {"comparators/loops.py": [7, 12]}}
ATTRIBUTED = {"policy-probe/anthropic.js": [4], "policy-probe/anthropic_requests.py": [5]}


def safe_environment():
    env = dict(os.environ)
    start = int(env.get("GIT_CONFIG_COUNT", "0"))
    for index, (key, value) in enumerate((("maintenance.auto", "false"), ("gc.auto", "0")), start):
        env[f"GIT_CONFIG_KEY_{index}"] = key
        env[f"GIT_CONFIG_VALUE_{index}"] = value
    env["GIT_CONFIG_COUNT"] = str(start + 2)
    return env


def git(repo, env, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        env=env, capture_output=True, check=True, timeout=15,
    ).stdout


def put(repo, path, content):
    destination = repo / path
    destination.parent.mkdir(parents=True, exist_ok=True)
    source = content.encode() if isinstance(content, str) else content
    if path.endswith(".py"):
        ast.parse(source, filename=path)
    destination.write_bytes(source)


def commit(repo, env, message):
    git(repo, env, "add", "--all")
    git(repo, env, "commit", "-qm", message)
    return git(repo, env, "rev-parse", "HEAD").decode().strip()


def stage_pins(repo, upstream, env):
    proof = {}
    for family in ("anthropic-missing-system-prompt", "gemini-missing-system-instruction"):
        for language, suffix in (("javascript", "js"), ("python", "py")):
            name = f"{family}-{language}"
            stem = f"ai/ai-best-practices/{family}/{name}"
            definition = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
            source = git(upstream, env, "show", f"{PIN}:{stem}.{suffix}")
            assert re.findall(rb"^\s*- id: (.+)$", definition, re.MULTILINE) == [name.encode()]
            path = f"pins/{name}.{suffix}"
            put(repo, path, source)
            markers = {"ruleid": [], "ok": []}
            for line, value in enumerate(source.decode().splitlines(), 1):
                if match := re.fullmatch(rf"\s*(?:#|//)\s*(ruleid|ok):\s*{name}\s*", value):
                    markers[match[1]].append(line + 1)
            proof[name] = {"definition": f"{stem}.yaml", "source": f"{stem}.{suffix}", "fixture": path,
                           "definition_sha256": sha256(definition).hexdigest(),
                           "source_sha256": sha256(source).hexdigest(), "markers": markers}
    return proof


def observe(cli, repo, report, env, base, head, expected, ids=IDS):
    env = dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(ids)),
               XDG_CACHE_HOME=str(report.parent / "cache"))
    result = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
         "--report-json", report],
        cwd=repo, env=env, capture_output=True, timeout=60,
    )
    assert report.is_file(), result.stderr.decode()
    data = json.loads(report.read_bytes())
    assert data["target"]["commits"] == {"base": base, "head": head}
    coverage = data.get("analysisCoverage", [])
    assert result.returncode == 0 and not coverage, (coverage, result.stderr.decode())
    exact = {}
    for finding in data["findings"]:
        rule = finding["source"].get("ruleId")
        if rule in ids:
            loc = finding["location"]
            exact.setdefault(rule, {}).setdefault(loc["path"], []).append(loc["range"]["startLine"])
    for paths in exact.values():
        for lines in paths.values():
            lines.sort()
    assert exact == expected, exact
    return {"base": base, "head": head, "exact_findings": exact, "analysis_coverage": coverage}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("upstream", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--candidate-sha")
    args = parser.parse_args()
    with args.cli.open("rb") as archive:
        digest = file_digest(archive, "sha256").hexdigest()
    if args.candidate_sha is None:
        assert digest == ARCHIVE_HASH, digest
    env = safe_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-ai-system-options-") as folder:
        stage = Path(folder)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Static system instructions and SDK ownership controls\n")
        base = commit(repo, env, "Empty fixture baseline")
        pins = stage_pins(repo, args.upstream, env)
        for target, source in SOURCES.items():
            put(repo, target, source)
        off = commit(repo, env, "Stage pinned sources and modeled SDK options")
        selected_ids = IDS | SYSTEM_IDS if args.candidate_sha else IDS
        runs = {"policy_off": observe(
            args.cli, repo, stage / "off.json", env, base, off, EXPECTED, selected_ids)}
        put(repo, ".autoreview/config.yaml", json.dumps(POLICY) + "\n")
        on = commit(repo, env, "Select existing attribution policy as a scope comparator")
        runs["attribution_policy_on"] = observe(
            args.cli, repo, stage / "on.json", env, base, on,
            dict(EXPECTED, **{ATTRIBUTION: ATTRIBUTED}), selected_ids)
        if args.candidate_sha:
            checks = dict(POLICY["artifactChecks"], aiSystemInstructionPaths=[
                "selected/**", "pins/anthropic-missing-system-prompt-*"])
            put(repo, ".autoreview/config.yaml", json.dumps({"artifactChecks": checks}) + "\n")
            system_on = commit(repo, env, "Select system-instruction roles and attribution controls")
            runs["system_policy_on"] = observe(
                args.cli, repo, stage / "system.json", env, base, system_on,
                dict(EXPECTED, **{ATTRIBUTION: ATTRIBUTED}, **SYSTEM_EXPECTED), selected_ids)
    print(json.dumps({"archive_commit": args.candidate_sha or ARCHIVE, "archive_sha256": digest, "semgrep_pin": PIN,
                      "pins": pins, "control_sha256": {p: sha256(s.encode()).hexdigest() for p, s in SOURCES.items()},
                      "runs": runs}, indent=2))


if __name__ == "__main__":
    main()
