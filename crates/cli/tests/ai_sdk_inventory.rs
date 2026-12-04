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
"#,
            ),
            (
                "source.go",
                "package sample\nimport \"google.golang.org/genai\"\n",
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
            )
        })
        .collect();
    assert_eq!(
        observations,
        [
            ("source.go", "google.golang.org/genai"),
            ("source.py", "openai"),
            ("source.ts", "@google/generative-ai"),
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
}
