# Provider credential replay

The native static checks report literal credentials in known Anthropic, Google,
and OpenAI Go SDK calls. A shared rule detects a recognized provider key shape
assigned directly in Go, JavaScript, Python, or Ruby. Both rules register the
literal range so overlapping findings omit credential text.

Run the replay with a built AutoReview CLI and a checkout containing the pinned
Semgrep rules commit.

```sh
python3 docs/semgrep-audit/provider-credentials/replay.py \
  /path/to/autoreview /path/to/semgrep-rules \
  --receipt /tmp/provider-credentials.json
```

The replay stages unchanged pinned files and generated offline controls in a
temporary repository. It checks exact native locations for 21 positive and
20 clean pinned markers, plus 19 independent controls. It scans the full JSON
report and CLI output for detected credential text. The receipt records hashes
and locations. The Go fixtures exercise detection without a buildable module,
so the receipt records unrelated package and linter coverage issues. Native
findings require a recognized key shape and SDK import binding where applicable.
The ledger records the differences from the upstream prefix rules.
