# Provider credential replay

The native static checks report literal credentials in known Anthropic, Google,
and OpenAI Go SDK calls and in known OpenAI, Cohere, and Mistral Python and
JavaScript SDK calls. A shared rule detects recognized provider key shapes
assigned directly in Go, JavaScript, Python, or Ruby. The checks register
literal ranges so overlapping findings omit credential text.

Run the replay with a built AutoReview CLI and a checkout containing the pinned
Semgrep rules commit.

```sh
python3 docs/semgrep-audit/provider-credentials/replay.py \
  /path/to/autoreview /path/to/semgrep-rules \
  --receipt /tmp/provider-credentials.json
```

The replay stages unchanged pinned files and offline controls in a temporary
repository. It checks 28 reported positives, 40 clean markers, and 28
independent controls. It records three unmatched positive markers with their
reasons. Two have abbreviated project key strings and one uses a legacy
constructor without an import. Separate controls verify imported clients with
a credential-shaped project key and an explicitly imported legacy constructor.
The replay scans the full JSON report and CLI output for detected credential
text. The receipt records hashes, locations, and unrelated linter and type
coverage issues for the Go fixtures, which lack a buildable Go module.
