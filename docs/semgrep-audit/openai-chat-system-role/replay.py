"""Replay the two pinned OpenAI Chat Completions system-role rules."""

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
ARCHIVE = "5f7c4278ce1db30b60b6dcec833c62232ae43983"
ARCHIVE_HASH = "ccec23c568124c82f9e99b1f54f33705fd87182dfc3ff72e81919de4ca95a33d"
ROOT = "ai/ai-best-practices/openai-missing-system-message"
BUDGET = "openai-chat-completion-output-budget-required"
ATTRIBUTION = "openai-responses-safety-identifier-required"
INSTRUCTION = "openai-chat-system-instruction-required"
SOURCES = {
    "selected/chat.cjs": """const OpenAI = require("openai");
const client = new OpenAI();
const model = "gpt-4";
const user = { role: "user", content: "Summarize these shelf labels." };
const system = { role: "system", content: "Return an inventory summary." };
const withoutInstruction = [user];
const withInstruction = [system, user];

async function scoped(extra, role, maybeContent) {
  await client.chat.completions.create({ model, max_tokens: 128, messages: withoutInstruction });
  await client.chat.completions.create({ model, max_tokens: 128, messages: withInstruction });
  await client.chat.completions.create({ model, max_tokens: 128, messages: [{ role: "system", content: "" }, user] });
  await client.chat.completions.create({ model, max_tokens: 128, messages: [{ role: "system", content: "   " }, user] });
  await client.chat.completions.create({ model, max_tokens: 128, messages: [{ role: "system", content: maybeContent }, user] });
  await client.chat.completions.create({ model, max_tokens: 128, messages: [{ role, content: "Return an inventory summary." }, user] });
  await client.chat.completions.create({ model, max_tokens: 128, messages: [...extra, user] });
}

async function lookalike(client) {
  await client.chat.completions.create({ model, max_tokens: 128, messages: [user] });
}
""",
    "selected/chat.mjs": """import OpenAI from "openai";

const client = new OpenAI();
const model = "gpt-4.1-mini";
const user = { role: "user", content: "Summarize these shelf labels." };
const baseline = { model, max_completion_tokens: 128, messages: [user] };

export async function scoped(runtime) {
  await client.chat.completions.create(baseline);
  await client.chat.completions.create({ ...baseline, messages: [{ role: "developer", content: "Return an inventory summary." }, user] });
  await client.chat.completions.create({ ...baseline, ...runtime });
  await client.chat.completions.create({ model, max_completion_tokens: 128, messages: [{ role: "developer", content: [] }, user] });
  await client.chat.completions.create({ model, max_completion_tokens: 128, messages: [{ role: "developer", content: [{ type: "text", text: "Return an inventory summary." }] }, user] });
  await client.chat.completions.create({ model, max_completion_tokens: 128, messages: [] });
}
""",
    "selected/chat.ts": """import { OpenAI as Client } from "openai";
import type { ChatCompletionMessageParam } from "openai/resources/chat/completions";

const sdk = new Client();
const model = "gpt-4.1-mini";
const user = { role: "user", content: "Summarize these shelf labels." } as const;
const instruction = { role: "developer", content: "Return an inventory summary." } as const;
const scopedMessages: ChatCompletionMessageParam[] = [instruction, user];

export async function review(dynamicMessages: ChatCompletionMessageParam[]) {
  await sdk.chat.completions.create({ model, max_completion_tokens: 128, messages: [user] });
  await sdk.chat.completions.create({ model, max_completion_tokens: 128, messages: scopedMessages });
  await sdk.chat.completions.create({ model, max_completion_tokens: 128, messages: dynamicMessages });
}
""",
    "selected/chat_requests.py": """from openai import AsyncOpenAI, OpenAI
from openai.types.chat import ChatCompletionDeveloperMessageParam

MODEL = "gpt-4.1-mini"
PROMPT = "Return an inventory summary."
USER = {"role": "user", "content": "Summarize these shelf labels."}

def scoped(content, role, external):
    sdk = OpenAI()
    messages = [USER]
    sdk.chat.completions.create(model=MODEL, max_completion_tokens=128, messages=messages)
    with_instruction = [{"role": "developer", "content": PROMPT}, USER]
    sdk.chat.completions.create(model=MODEL, max_completion_tokens=128, messages=with_instruction)
    sdk.chat.completions.create(model=MODEL, max_completion_tokens=128, messages=[{"role": "developer", "content": []}, USER])
    sdk.chat.completions.create(model=MODEL, max_completion_tokens=128, messages=[{"role": "developer", "content": content}, USER])
    sdk.chat.completions.create(model=MODEL, max_completion_tokens=128, messages=[{"role": role, "content": PROMPT}, USER])
    sdk.chat.completions.create(model=MODEL, max_completion_tokens=128, messages=[*external, USER])
    args = {"model": MODEL, "max_completion_tokens": 128, "messages": with_instruction}
    sdk.chat.completions.create(**args)

async def scoped_async():
    sdk = AsyncOpenAI()
    developer: ChatCompletionDeveloperMessageParam = {"role": "developer", "content": PROMPT}
    await sdk.chat.completions.create(model=MODEL, max_completion_tokens=128, messages=[developer, USER])
    await sdk.chat.completions.create(model=MODEL, max_completion_tokens=128, messages=[USER])

def unrelated(sdk):
    sdk.chat.completions.create(model=MODEL, max_completion_tokens=128, messages=[USER])
""",
    "calibration/imported_esm.mjs": """import OpenAI from "openai";
const client = new OpenAI();
export async function call() {
  return await client.chat.completions.create({ model: "gpt-4", messages: [{ role: "system", content: "Use one sentence." }, { role: "user", content: "Hello" }] });
}
""",
    "calibration/named_ts.ts": """import { OpenAI as Api } from "openai";
const client = new Api();
export async function call() {
  return await client.chat.completions.create({ model: "gpt-4.1-mini", messages: [{ role: "developer", content: "Use one sentence." }, { role: "user", content: "Hello" }] });
}
""",
    "calibration/async_requests.py": """from openai import AsyncOpenAI

async def call():
    client = AsyncOpenAI()
    return await client.chat.completions.create(model="gpt-4.1-mini", messages=[{"role": "developer", "content": "Use one sentence."}, {"role": "user", "content": "Hello"}])
""",
    "selected/local/lookalike.py": """from openai import OpenAI

def use_local():
    sdk = OpenAI()
    return sdk.chat.completions.create(model="gpt-4", max_tokens=32, messages=[{"role": "user", "content": "Hello"}])
""",
    "selected/local/openai.py": """from types import SimpleNamespace

class OpenAI:
    def __init__(self):
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=dict))
""",
    "utility/hello.cjs": """const OpenAI = require("openai");
const sdk = new OpenAI();
async function greet() {
  return await sdk.chat.completions.create({ model: "gpt-4", max_tokens: 32, messages: [{ role: "user", content: "Hello" }] });
}
""",
    "utility/hello.py": """from openai import OpenAI

def greet():
    sdk = OpenAI()
    return sdk.chat.completions.create(model="gpt-4", max_tokens=32, messages=[{"role": "user", "content": "Hello"}])
""",
    "responses/probe.mjs": """import OpenAI from "openai";
const sdk = new OpenAI();

export async function responses(conversation) {
  await sdk.responses.create({ model: "gpt-4.1-mini", input: "Summarize the shelf labels.", instructions: "Return an inventory summary." });
  await sdk.responses.create({ model: "gpt-4.1-mini", input: "Summarize the shelf labels.", previous_response_id: conversation, safety_identifier: "opaque-audit-id" });
}
""",
    "responses/probe.py": """from openai import OpenAI

def responses(conversation):
    sdk = OpenAI()
    sdk.responses.create(model="gpt-4.1-mini", input="Summarize the shelf labels.", instructions="Return an inventory summary.")
    sdk.responses.create(model="gpt-4.1-mini", input=[{"role": "developer", "content": "Return an inventory summary."}, {"role": "user", "content": "Summarize the shelf labels."}], safety_identifier="opaque-audit-id")
    sdk.responses.create(model="gpt-4.1-mini", input="Summarize the shelf labels.", previous_response_id=conversation, safety_identifier="opaque-audit-id")
""",
}

BUDGET_POLICY = {"openAiChatCompletionBudget": True}
ATTRIBUTION_POLICY = {"aiSdkAttribution": [
    {"paths": ["responses/*.mjs", "responses/*.py"], "checks": ["openAiResponsesSafetyIdentifier"]},
]}
BUDGET_EXPECTED = {BUDGET: {
    "pins/openai-missing-system-message-js.js": [5, 13],
    "pins/openai-missing-system-message-python.py": [6, 14, 24, 33],
    "calibration/imported_esm.mjs": [4],
    "calibration/named_ts.ts": [4],
    "calibration/async_requests.py": [5],
}}
ATTRIBUTION_EXPECTED = {ATTRIBUTION: {"responses/probe.mjs": [5], "responses/probe.py": [5]}}
INSTRUCTION_POLICY = {"aiSystemInstructionPaths": ["pins/*", "selected/**"]}
PROVED_PYTHON = """from openai import AsyncOpenAI, OpenAI

def scoped(maybe_role):
    sdk = OpenAI()
    request = [{"role": "user", "content": "Summarize the shelf labels."}]
    sdk.chat.completions.create(model="gpt-4.1-mini", max_completion_tokens=128, messages=request)
    sdk.chat.completions.create(model="gpt-4.1-mini", max_completion_tokens=128, messages=[{"role": "developer", "content": []}, {"role": "user", "content": "Hello"}])
    sdk.chat.completions.create(model="gpt-4.1-mini", max_completion_tokens=128, messages=[{"role": "developer", "content": "Use one sentence."}, {"role": "user", "content": "Hello"}])
    sdk.chat.completions.create(model="gpt-4.1-mini", max_completion_tokens=128, messages=[{"role": maybe_role, "content": "Use one sentence."}, {"role": "user", "content": "Hello"}])

async def scoped_async():
    sdk = AsyncOpenAI()
    await sdk.chat.completions.create(model="gpt-4.1-mini", max_completion_tokens=128, messages=[{"role": "user", "content": "Hello"}])
"""
PROVED_COMMONJS = """const OpenAI = require("openai");
const sdk = new OpenAI();

async function scoped() {
    const user = { role: "user", content: "Summarize the shelf labels." };
    const messages = [user];
    await sdk.chat.completions.create({ model: "gpt-4.1-mini", max_completion_tokens: 128, messages });
    await sdk.chat.completions.create({ model: "gpt-4.1-mini", max_completion_tokens: 128, messages: [{ role: "system", content: " " }, user] });
    await sdk.chat.completions.create({ model: "gpt-4.1-mini", max_completion_tokens: 128, messages: [{ role: "system", content: "Use one sentence." }, user] });
}

async function alternate(transport, options) {
    const custom = new OpenAI({ fetch: transport });
    await custom.chat.completions.create({ model: "gpt-4.1-mini", max_completion_tokens: 128, messages: [{ role: "user", content: "Hello" }] });
    await sdk.chat.completions.create({ model: "gpt-4.1-mini", max_completion_tokens: 128, messages: [{ role: "user", content: "Hello" }] }, options);
}
"""
CANDIDATE_SOURCES = {
    "selected/proved-chat.cjs": PROVED_COMMONJS,
    "selected/proved_chat_requests.py": PROVED_PYTHON,
}
INSTRUCTION_EXPECTED = {INSTRUCTION: {
    "pins/openai-missing-system-message-js.js": [5],
    "pins/openai-missing-system-message-python.py": [6, 14],
    "selected/chat.mjs": [9, 12],
    "selected/chat.ts": [11],
    "selected/proved-chat.cjs": [7, 8],
    "selected/proved_chat_requests.py": [6, 7, 13],
}}


def safe_environment():
    env = dict(os.environ)
    start = int(env.get("GIT_CONFIG_COUNT", "0"))
    for i, (key, value) in enumerate((("maintenance.auto", "false"), ("gc.auto", "0")), start):
        env[f"GIT_CONFIG_KEY_{i}"] = key
        env[f"GIT_CONFIG_VALUE_{i}"] = value
    env["GIT_CONFIG_COUNT"] = str(start + 2)
    return env


def git(repo, env, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        env=env, capture_output=True, check=True, timeout=15,
    ).stdout


def put(repo, path, content):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    content = content.encode() if isinstance(content, str) else content
    if path.endswith(".py"):
        ast.parse(content, filename=path)
    target.write_bytes(content)


def commit(repo, env, name):
    git(repo, env, "add", "--all")
    git(repo, env, "commit", "-qm", name)
    return git(repo, env, "rev-parse", "HEAD").decode().strip()


def stage_pins(repo, upstream, env):
    records = {}
    for language, extension in [("js", "js"), ("python", "py")]:
        name = f"openai-missing-system-message-{language}"
        stem = f"{ROOT}/{name}"
        definition = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, env, "show", f"{PIN}:{stem}.{extension}")
        assert re.findall(rb"^\s*- id: (.+)$", definition, re.MULTILINE) == [name.encode()]
        path = f"pins/{name}.{extension}"
        put(repo, path, source)
        markers = {"ruleid": [], "ok": []}
        for line, value in enumerate(source.decode().splitlines(), 1):
            if match := re.fullmatch(rf"\s*(?:#|//)\s*(ruleid|ok):\s*{name}\s*", value):
                markers[match[1]].append(line + 1)
        records[name] = {"definition": f"{stem}.yaml", "source": f"{stem}.{extension}", "fixture": path,
                         "source_sha256": sha256(source).hexdigest(), "definition_sha256": sha256(definition).hexdigest(),
                         "markers": markers}
    return records


def observe(cli, repo, report, env, base, head, expected, candidate):
    selected = {BUDGET, ATTRIBUTION}
    if candidate:
        selected.add(INSTRUCTION)
    env = dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(selected)),
               XDG_CACHE_HOME=str(report.parent / "cache"))
    run = subprocess.run(
        [cli, "diff", "--static-only", "--base", base, "--head", head, "--expected-head", head,
         "--report-json", report],
        cwd=repo, env=env, capture_output=True, timeout=65,
    )
    assert report.is_file(), run.stderr.decode()
    result = json.loads(report.read_bytes())
    assert result["target"]["commits"] == {"base": base, "head": head}
    coverage = result.get("analysisCoverage", [])
    assert run.returncode == 0 and not coverage, (coverage, run.stderr.decode())
    exact = {}
    for item in result["findings"]:
        rule = item["source"].get("ruleId")
        where = item["location"]
        if rule in selected:
            exact.setdefault(rule, {}).setdefault(where["path"], []).append(where["range"]["startLine"])
    for paths in exact.values():
        for lines in paths.values():
            lines.sort()
    assert exact == expected, exact
    return {"base": base, "head": head, "exact_findings": exact, "analysis_coverage": coverage}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("upstream", type=lambda p: Path(p).resolve(strict=True))
    parser.add_argument("--candidate-sha")
    args = parser.parse_args()
    with args.cli.open("rb") as image:
        digest = file_digest(image, "sha256").hexdigest()
    if not args.candidate_sha:
        assert digest == ARCHIVE_HASH, digest
    env = safe_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-openai-chat-role-") as folder:
        stage = Path(folder)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Static OpenAI Chat Completions role controls\n")
        base = commit(repo, env, "Empty static fixture baseline")
        pins = stage_pins(repo, args.upstream, env)
        sources = SOURCES | CANDIDATE_SOURCES if args.candidate_sha else SOURCES
        for path, content in sources.items():
            put(repo, path, content)
        off = commit(repo, env, "Pinned system-role sources and authored controls")
        runs = {"policy_off": observe(args.cli, repo, stage / "off.json", env, base, off, {}, args.candidate_sha)}
        put(repo, ".autoreview/config.yaml", json.dumps({"artifactChecks": BUDGET_POLICY}) + "\n")
        budget_on = commit(repo, env, "Enable existing Chat Completions output budget")
        runs["budget_policy_on"] = observe(
            args.cli, repo, stage / "budget.json", env, base, budget_on, BUDGET_EXPECTED, args.candidate_sha)
        put(repo, ".autoreview/config.yaml", json.dumps({"artifactChecks": ATTRIBUTION_POLICY}) + "\n")
        attribution_on = commit(repo, env, "Enable existing scoped Responses attribution")
        runs["responses_attribution_on"] = observe(
            args.cli, repo, stage / "attribution.json", env, base, attribution_on, ATTRIBUTION_EXPECTED, args.candidate_sha)
        if args.candidate_sha:
            put(repo, ".autoreview/config.yaml", json.dumps({"artifactChecks": INSTRUCTION_POLICY}) + "\n")
            instructions_on = commit(repo, env, "Enable selected Chat Completions instructions")
            runs["instruction_policy_on"] = observe(
                args.cli, repo, stage / "instructions.json", env, base, instructions_on,
                INSTRUCTION_EXPECTED, args.candidate_sha,
            )
    print(json.dumps({"cli_commit": args.candidate_sha or ARCHIVE, "cli_sha256": digest, "semgrep_pin": PIN,
                      "pins": pins, "controls_sha256": {p: sha256(t.encode()).hexdigest() for p, t in sources.items()},
                      "runs": runs}, indent=2))


if __name__ == "__main__":
    main()
