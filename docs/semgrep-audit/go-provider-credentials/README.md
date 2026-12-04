# Go provider credential replay

The native static checks report literal credentials in known Anthropic, Google,
and OpenAI SDK calls and direct Go variable declarations containing recognized
provider key shapes. They register the literal range with the shared redaction
registry so overlapping findings omit credential text.

Run the replay with a built AutoReview CLI and a checkout containing the pinned
Semgrep rules commit.

```sh
python3 docs/semgrep-audit/go-provider-credentials/replay.py \
  /path/to/autoreview /path/to/semgrep-rules \
  --receipt /tmp/go-provider-credentials.json
```

The replay stages unchanged pinned Go files and generated offline controls in a
temporary repository. It checks exact native locations, including seven positive
and ten clean pinned markers, and scans the full native JSON report and CLI
output for detected credential text. The receipt records hashes and locations.
The pinned files exercise detection without a buildable Go module, so the
receipt records unrelated package and linter coverage issues. Native findings
require a recognized key shape and SDK import binding where applicable. The
ledger records the differences from the upstream prefix rules.
