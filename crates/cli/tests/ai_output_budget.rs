use assert_cmd::Command;
use autoreview_schema::ReviewReport;
use autoreview_test_support::init_repo_with_diff;

const RULE: &str = "openai-chat-completion-output-budget-required";

#[test]
fn openai_chat_budget_is_opt_in_and_accepts_current_and_legacy_limits() {
    for config in [
        "{}",
        "artifactChecks:\n  openAiChatCompletionBudget: true\n",
    ] {
        let repo = init_repo_with_diff(
            &[("README.md", "# Fixture\n")],
            &[
                (".autoreview/config.yaml", config),
                (
                    "chat.js",
                    r#"const OpenAI = require("openai");
const client = new OpenAI();
client.chat.completions.create({ model: "gpt-4", messages: [] });
client.chat.completions.create({ model: "gpt-4", messages: [], max_tokens: 200 });
client.chat.completions.create({ model: "gpt-4", messages: [], max_completion_tokens: 200 });
client.chat.completions.create({ model: "gpt-4", messages: [], ...options });
unrelated.chat.completions.create({ model: "gpt-4", messages: [] });
"#,
                ),
                (
                    "chat.py",
                    r#"from openai import AsyncOpenAI
client = AsyncOpenAI()
client.chat.completions.create(model="gpt-4", messages=[])
client.chat.completions.create(model="gpt-4", messages=[], max_completion_tokens=200)
client.chat.completions.create(model="gpt-4", messages=[], max_tokens=200)
client.chat.completions.create(model="gpt-4", messages=[], **options)
unrelated.chat.completions.create(model="gpt-4", messages=[])
"#,
                ),
            ],
            "Add Chat Completions calls",
        );
        let output = tempfile::tempdir().unwrap();
        let report = output.path().join("report.json");
        Command::cargo_bin("autoreview")
            .unwrap()
            .current_dir(repo.path())
            .env("XDG_CACHE_HOME", output.path())
            .args(["diff", "--base", "HEAD~1", "--static-only", "--report-json"])
            .arg(&report)
            .assert()
            .success();
        let report: ReviewReport = serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap();
        let mut hits: Vec<_> = report
            .findings
            .into_iter()
            .filter(|finding| finding.source.rule_id.as_deref() == Some(RULE))
            .map(|finding| (finding.location.path, finding.location.range.start_line))
            .collect();
        hits.sort_unstable();
        if config == "{}" {
            assert!(hits.is_empty());
        } else {
            assert_eq!(hits, [("chat.js".into(), 3), ("chat.py".into(), 3)]);
        }
    }
}
