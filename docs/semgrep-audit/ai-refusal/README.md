# Provider refusal checks before JSON parsing

Run the replay with a built AutoReview CLI and the pinned Semgrep rules checkout.

```sh
python3 docs/semgrep-audit/ai-refusal/replay.py \
  target/debug/autoreview /path/to/semgrep-rules
```

The replay scans the raw upstream definitions' Python and JavaScript fixtures
and independent controls in one static diff. The controls parse content from
resolved Anthropic Messages and OpenAI Chat Completions calls. For each provider
and language, the replay checks the exact parse line and its related request
location. It also checks that response guards, content reads without parsing,
and a shadowed JavaScript parser stay quiet.

Each upstream positive stops at reading a response field. AutoReview requires
evidence that the same response feeds JSON decoding, so the four upstream
mappings remain partial. The analysis models synchronous Python clients and
awaited JavaScript requests, stock SDK configuration, local response bindings,
and the first content block or completion choice. Other forms of consumption,
cross-scope response flow, computed indexes, and indirect refusal handling need
additional evidence.

[Exact findings and fixture hashes](candidate.json)
