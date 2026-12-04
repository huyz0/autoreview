"""Verify the native AI inventory on pinned Git source and controls."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
FIXTURES = {
    "python/detect-anthropic.py": [(2, "anthropic")],
    "python/detect-gemini.py": [(2, "google.generativeai")],
    "python/detect-huggingface.py": [(2, "huggingface_hub")],
    "python/detect-langchain.py": [
        (2, "langchain_openai"), (8, "langchain_community.llms"),
        (13, "langchain_anthropic"), (19, "langchain_cohere"),
    ],
    "python/detect-mistral.py": [(3, "mistralai.client"), (5, "mistralai.models.chat_completion")],
    "python/detect-openai.py": [(3, "openai")],
    "python/detect-pytorch.py": [(2, "torch")],
    "python/detect-tensorflow.py": [(2, "tensorflow"), (6, "tensorflow.keras"), (8, "tensorflow.keras")],
    "typescript/detect-anthropic.ts": [(2, "@anthropic-ai/sdk")],
    "typescript/detect-gemini.ts": [(2, "@google/generative-ai")],
    "typescript/detect-mistral.ts": [(2, "@mistralai/mistralai")],
    "typescript/detect-openai.ts": [(2, "openai")],
    "typescript/detect-promptfoo.ts": [(2, "promptfoo")],
    "typescript/detect-vercel-ai.ts": [
        (2, "ai"), (4, "@ai-sdk/openai"), (12, "ai"), (14, "@ai-sdk/anthropic"),
        (22, "ai"), (24, "@ai-sdk/google"), (32, "ai"), (34, "@ai-sdk/mistral"),
        (42, "ai"),
    ],
    "go/detect-gemini.go": [(2, "github.com/google/generative-ai-go/genai")],
    "go/detect-openai.go": [(13, "github.com/sashabaranov/go-openai")],
    "csharp/detect-openai.cs": [(2, "OpenAI.Chat")],
    "dart/detect-gemini.dart": [(2, "package:google_generative_ai/google_generative_ai.dart")],
    "generic/detect-generic-ai-api.js": [],
    "kotlin/detect-gemini.kt": [],
    "swift/detect-apple-core-ml.swift": [],
    "swift/detect-gemini.swift": [(2, "GoogleGenerativeAI")],
}
CONTROLS = {
    "controls/broken/package.json": '{"dependencies": {"openai": "^1.0.0",}}\n',
    "controls/package.json": (
        '{\n'
        '  "dependencies": {\n'
        '    "openai": "^4.0.0",\n'
        '    "@google/genai": "file:../local",\n'
        '    "@ai-sdk/openai": "latest"\n'
        '  },\n'
        '  "devDependencies": {\n'
        '    "promptfoo": "^1.0.0",\n'
        '    "anthropic": "^1.0.0"\n'
        '  }\n'
        '}\n'
    ),
    "controls/pyproject.toml": (
        '[project]\n'
        'dependencies = [\n'
        '  "OpenAI[tools]>=1.2",\n'
        '  "google-genai @ https://example.invalid/local.whl",\n'
        "  \"TensorFlow>=2; python_version < '3.12'\",\n"
        '  "mistralai[bad",\n'
        ']\n'
        '[project.optional-dependencies]\n'
        'eval = ["HuggingFace-Hub~=0.2"]\n'
    ),
    "controls/broken.ts": 'import OpenAI from "openai";\nconst = 1;\n',
    "controls/reference.py": (
        "from google import generativeai as genai\n"
        "from . import openai\n"
        "import openai_mock, anthropic as sdk\n"
        'label = "import torch"\n'
        "from tensorflow . keras import layers\n"
    ),
    "controls/reference.ts": (
        'export { type OpenAI } from "openai";\n'
        'void import("@google/genai");\n'
        'import { OpenAI } from "./openai";\n'
        'import { redirected } from "openai/../local";\n'
        'function custom(require: (x: string) => void) { require("openai"); }\n'
        'const load = require;\n'
        'load("openai");\n'
        'import { other } from "@ai-sdk/not-a-mapped-package";\n'
    ),
    "controls/reference.go": (
        'package sample\nimport "github.com/google/generative-ai-go/genai"\n'
        'var _ *genai.Client\n'
    ),
    "controls/reference.cs": (
        'using Assistant = global::OpenAI.Chat.ChatClient;\n'
        'using Shadow::OpenAI.Chat;\n'
        'using OpenAIMock.Chat;\n'
    ),
    "controls/reference.dart": (
        "import 'package:google_generative_ai/google_generative_ai.dart' as gemini;\n"
        "import 'package:google_generative_ai_mock/client.dart';\n"
        "import 'package:google_generative_ai/src/default.dart'\n"
        "    if (dart.library.io) 'package:example/default.dart';\n"
    ),
    "controls/reference.kt": (
        'package sample\n'
        'import com.google.ai.client.generativeai.GenerativeModel as Model\n'
        'import com.google.genai.*\n'
        'import com.google.ai.sample.feature.chat.ChatRoute\n'
    ),
    "controls/reference.swift": (
        'import struct CoreML.MLModelConfiguration\n'
        'import GoogleGenerativeAIMock\n'
        'import Vision\n'
        'let config = MLModelConfiguration()\n'
        'let local = GenerativeModel()\n'
    ),
    "controls/shadowed.swift": (
        'import Vision\n'
        'struct VNCoreMLModel {}\n'
        'let local = VNCoreMLModel()\n'
    ),
    "controls/endpoints.ts": (
        'send("https://API.OPENAI.COM/v1/chat/completions?key=fixture-only");\n'
        'send(`https://${hostname}/v1/chat/completions`);\n'
        'send("https://api.openai.com.example.invalid/");\n'
        'send("https://api.openai.com@example.invalid/v1/chat/completions");\n'
        'send("https://example.invalid/v1/chat/completions-preview");\n'
        'const irrelevant = "https://api.openai.com";\n'
    ),
}
EXPECTED_CONTROLS = {
    "controls/reference.py": [(1, "google.generativeai"), (3, "anthropic"), (5, "tensorflow.keras")],
    "controls/reference.ts": [(1, "openai"), (2, "@google/genai")],
    "controls/reference.go": [(2, "github.com/google/generative-ai-go/genai")],
    "controls/reference.cs": [(1, "OpenAI.Chat.ChatClient")],
    "controls/reference.dart": [(1, "package:google_generative_ai/google_generative_ai.dart")],
    "controls/reference.kt": [(2, "com.google.ai.client.generativeai.GenerativeModel"), (3, "com.google.genai")],
    "controls/reference.swift": [(1, "CoreML.MLModelConfiguration")],
}


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        capture_output=True, check=True,
    ).stdout


def digest(content):
    return hashlib.sha256(content).hexdigest()


def put(repo, path, content):
    dest = repo / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(content.encode() if isinstance(content, str) else content)


def commit(repo, label):
    git(repo, "add", "-A")
    git(repo, "commit", "--allow-empty", "-qm", label)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def pinned(repo, tree):
    fixtures = []
    expected = {}
    for path, imports in FIXTURES.items():
        rule = Path(path).stem
        definition = f"ai/{Path(path).with_suffix('.yaml')}"
        source = git(tree, "show", f"{PIN}:ai/{path}")
        yaml = git(tree, "show", f"{PIN}:{definition}")
        assert re.search(rf"^\s*- id: {re.escape(rule)}\s*$", yaml.decode(), re.MULTILINE)
        markers = []
        for line, value in enumerate(source.decode().splitlines(), 1):
            if re.fullmatch(rf"\s*(?://|#)\s*ruleid:\s*{re.escape(rule)}\s*", value):
                markers.append(line + 1)
        staged = f"pinned/{path}"
        put(repo, staged, source)
        if imports:
            expected[staged] = imports
        fixtures.append({
            "path": f"ai/{path}",
            "upstream_rule": rule,
            "markers": markers,
            "fixture_sha256": digest(source),
            "definition_sha256": digest(yaml),
        })
    return fixtures, expected


def inventory(cli, repo, ref):
    run = subprocess.run(
        [cli, "inventory", "ai-sdks", "--ref", ref], cwd=repo,
        capture_output=True, check=True,
    )
    return json.loads(run.stdout)


def replay(cli, tree, repo):
    git(repo, "init", "-q")
    base = commit(repo, "Empty inventory baseline")
    fixtures, expected = pinned(repo, tree)
    for path, source in CONTROLS.items():
        put(repo, path, source)
    head = commit(repo, "Pinned imports and independent controls")
    expected.update(EXPECTED_CONTROLS)

    # The selected commit remains authoritative after a working tree edit.
    put(repo, "controls/reference.py", "import tensorflow\n")
    assert inventory(cli, repo, base) == {"commit": base, "observations": []}
    data = inventory(cli, repo, head)
    assert data["commit"] == head
    assert data.get("coverage") == [
        {"path": "controls/broken.ts", "reason": "parse_failed"},
        {"path": "controls/broken/package.json", "reason": "parse_failed"},
    ], data
    actual = {}
    for item in data["observations"]:
        assert item["detectorId"] == "ai-sdk-import-inventory", item
        path = item["path"]
        if path.startswith("pinned/"):
            assert item["family"] == Path(path).stem.removeprefix("detect-"), item
        actual.setdefault(path, []).append((item["line"], item["importedModule"]))
    assert actual == expected, {"wanted": expected, "actual": actual}
    declarations = [
        (entry["detectorId"], entry["path"], entry["line"], entry["package"], entry["group"])
        for entry in data["declarations"]
    ]
    decl = "ai-sdk-dependency-inventory"
    assert declarations == [
        (decl, "controls/package.json", 3, "openai", "dependencies"),
        (decl, "controls/package.json", 5, "@ai-sdk/openai", "dependencies"),
        (decl, "controls/package.json", 8, "promptfoo", "devDependencies"),
        (decl, "controls/pyproject.toml", 3, "openai", "dependencies"),
        (decl, "controls/pyproject.toml", 5, "tensorflow", "dependencies"),
        (decl, "controls/pyproject.toml", 9, "huggingface-hub", "optional-dependencies.eval"),
    ], declarations
    endpoints = [
        (entry["detectorId"], entry["path"], entry["line"], entry["openaiHost"], entry["chatCompletionsPath"])
        for entry in data["endpoints"]
    ]
    endpoint = "ai-endpoint-inventory"
    assert endpoints == [
        (endpoint, "controls/endpoints.ts", 1, True, True),
        (endpoint, "controls/endpoints.ts", 2, False, True),
        (endpoint, "pinned/generic/detect-generic-ai-api.js", 3, False, True),
    ], endpoints
    uses = [
        (entry["detectorId"], entry["path"], entry["line"], entry["family"], entry["module"], entry["symbol"])
        for entry in data["frameworkUses"]
    ]
    detector = "ai-sdk-swift-framework-inventory"
    assert uses == [
        (detector, "controls/reference.swift", 4, "apple-core-ml", "CoreML", "MLModelConfiguration"),
        (detector, "pinned/swift/detect-apple-core-ml.swift", 245, "apple-core-ml", "Vision", "VNCoreMLModel"),
        (detector, "pinned/swift/detect-gemini.swift", 6, "gemini", "GoogleGenerativeAI", "GenerativeModel"),
    ], uses
    return {"upstream_pin": PIN, "cli_sha256": digest(cli.read_bytes()),
            "fixtures": fixtures, "coverage": data["coverage"], "observations": data["observations"],
            "declarations": data["declarations"],
            "endpoints": data["endpoints"], "framework_uses": data["frameworkUses"],
            "controls_sha256": {path: digest(source.encode()) for path, source in CONTROLS.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ai-sdk-inventory-") as temp:
        repo = Path(temp) / "repo"
        repo.mkdir()
        evidence = replay(args.cli.resolve(), args.upstream.resolve(), repo)
    content = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(content)
    else:
        print(content, end="")


if __name__ == "__main__":
    main()
