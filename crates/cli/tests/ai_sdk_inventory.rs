use std::process::Command;

use autoreview_test_support::init_repo_with_diff;
use serde_json::{json, Value};

#[test]
fn sdk_inventory_reports_package_imports_at_the_selected_commit() {
    let repo = init_repo_with_diff(
        &[("README.md", "# Fixture\n")],
        &[
            (
                "package.json",
                r#"{"dependencies":{"openai":"^4.0.0","@google/genai":"file:../local"}}"#,
            ),
            (
                "pyproject.toml",
                "[project]\ndependencies = [\"HuggingFace-Hub[cli]>=0.2\"]\n",
            ),
            (
                "source.py",
                "import openai as client\nfrom . import anthropic\n",
            ),
            (
                "source.ts",
                r#"const { GoogleGenerativeAI } = require("@google/generative-ai");
function local(require: (path: string) => void) { require("openai"); }
import { redirect } from "openai/../local";
send("https://API.OPENAI.COM/v1/chat/completions?key=fixture-only");
send(`https://${hostname}/v1/chat/completions`);
send("https://api.openai.com.example.invalid/");
send("https://api.openai.com@example.invalid/v1/chat/completions");
send("https://example.invalid/v1/chat/completions-preview");
const irrelevant = "https://api.openai.com";
"#,
            ),
            (
                "source.go",
                "package sample\nimport \"google.golang.org/genai\"\n",
            ),
            (
                "Source.cs",
                "using Client = global::OpenAI.Chat.ChatClient;\nusing OpenAISample.Chat;\nusing MyVendor::OpenAI.Chat;\n",
            ),
            (
                "Source.kt",
                "package sample\nimport com.google.ai.client.generativeai.GenerativeModel as Model\nimport com.google.ai.sample.feature.chat.ChatRoute\nimport com.google.genai.*\n",
            ),
            (
                "source.swift",
                "import struct CoreML.MLModelConfiguration\nimport GoogleGenerativeAI\nimport GoogleGenerativeAIMock\nimport Vision\n",
            ),
            (
                "source.dart",
                "import 'package:google_generative_ai/src/client.dart' as gemini;\nimport 'package:google_generative_ai_mock/client.dart';\n",
            ),
        ],
        "Check SDK imports",
    );
    std::fs::write(repo.path().join("source.py"), "import tensorflow\n").unwrap();
    let inventory = |reference: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_autoreview"))
            .current_dir(repo.path())
            .args(["inventory", "ai-sdks", "--ref", reference])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };

    assert_eq!(inventory("HEAD~1")["observations"], json!([]));
    let report = inventory("HEAD");
    let observations: Vec<_> = report["observations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["path"].as_str().unwrap(),
                item["package"].as_str().unwrap(),
                item["importedModule"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        observations,
        [
            ("Source.cs", "OpenAI", "OpenAI.Chat.ChatClient"),
            (
                "Source.kt",
                "com.google.ai.client.generativeai",
                "com.google.ai.client.generativeai.GenerativeModel"
            ),
            ("Source.kt", "com.google.genai", "com.google.genai"),
            (
                "source.dart",
                "package:google_generative_ai",
                "package:google_generative_ai/src/client.dart"
            ),
            (
                "source.go",
                "google.golang.org/genai",
                "google.golang.org/genai"
            ),
            ("source.py", "openai", "openai"),
            ("source.swift", "CoreML", "CoreML.MLModelConfiguration"),
            ("source.swift", "GoogleGenerativeAI", "GoogleGenerativeAI"),
            (
                "source.ts",
                "@google/generative-ai",
                "@google/generative-ai"
            ),
        ]
    );
    let declarations: Vec<_> = report["declarations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["path"].as_str().unwrap(),
                item["package"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        declarations,
        [
            ("package.json", "openai"),
            ("pyproject.toml", "huggingface-hub")
        ]
    );
    assert_eq!(
        report["endpoints"],
        json!([
            {"path": "source.ts", "line": 4, "detectorId": "ai-endpoint-inventory",
             "openaiHost": true, "chatCompletionsPath": true},
            {"path": "source.ts", "line": 5, "detectorId": "ai-endpoint-inventory",
             "openaiHost": false, "chatCompletionsPath": true}
        ])
    );
}
