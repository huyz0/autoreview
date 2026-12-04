# Provider SDK literal credential provenance

This fixture-only tranche compares six pinned Anthropic, Hugging Face, and Gemini rules in Python and JavaScript. The checkout starts at `87ac4b1d2ef1252ef701271ac368a082c1ad3ec5`. The archived CLI is `python-hashability-focused-84ea1e2d` at `84ea1e2d2b399b89caffd38259d185f93a9386cb`. Its SHA-256 is `2561c3d0f897d5ab05c995017112622536cfb34bb8bbdca33be9347013f8e8a1`. Source comparison found no relevant credential or report-redaction change between those commits.

The replay authenticates the pin `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`, raw definition and fixture digests, and each annotated case location. It stages independently generated invalid test values only. The exact upstream literals are never copied into the test repository, report receipt, or command output, so this is structural provider-equivalence evidence. It does not retest the raw regex matching results. The archived optional Gitleaks evidence remains separate and the replay explicitly disables Gitleaks.

| Upstream path under `ai/ai-best-practices/` | Raw positives | Raw clean | Archived built-in provider credential finding |
| --- | --- | --- | --- |
| `anthropic-hardcoded-api-key/anthropic-hardcoded-api-key-python.yaml` | 6, 9 | 12, 15, 18, 21 | None |
| `anthropic-hardcoded-api-key/anthropic-hardcoded-api-key-javascript.yaml` | 5 | 8, 11, 14, 17 | None |
| `huggingface-hardcoded-api-key/huggingface-hardcoded-api-key-python.yaml` | 7, 10, 13, 16, 19 | 22, 25, 28, 31 | None |
| `huggingface-hardcoded-api-key/huggingface-hardcoded-api-key-javascript.yaml` | 5, 8 | 11, 14 | None |
| `gemini-hardcoded-api-key/gemini-hardcoded-api-key-python.yaml` | 7, 10 | 13, 16, 19 | None. Existing ledger records an optional Gitleaks partial mapping. |
| `gemini-hardcoded-api-key/gemini-hardcoded-api-key-javascript.yaml` | 5 | 8, 11, 14 | None |

## Proven credential boundaries

Anthropic Python supplies `api_key` on the direct `Anthropic` and `AsyncAnthropic` clients. Anthropic JavaScript uses `apiKey` on the package-owned options object. Current SDKs also support authentication modes beyond the pinned credential field, including workload identity. The test packet keeps those modes outside the proposed detector. A shadowed name, local lookalike module, unknown argument expansion, unrelated client property, mutable options object, or environment-supplied value stays quiet. [Anthropic Python SDK](https://github.com/anthropics/anthropic-sdk-python) [Anthropic JavaScript SDK](https://github.com/anthropics/anthropic-sdk-typescript)

Hugging Face Python accepts `token` and `api_key` on the owned `InferenceClient` and `AsyncInferenceClient`. Its first positional value selects a model. The supported Transformer path is the owned `transformers.AutoModel.from_pretrained(..., token=...)` call. Hugging Face JavaScript takes the token as the first positional input to the package-owned `InferenceClient`. A constructor alone does not establish the downstream provider identity, because the Python SDK can use credentials issued by directly routed inference providers. The initial diagnostic can report independently verified credential provenance at the SDK boundary. [Hugging Face Python inference reference](https://huggingface.co/docs/huggingface_hub/en/package_reference/inference_client) [Transformers model reference](https://huggingface.co/docs/transformers/en/main_classes/model) [Hugging Face JavaScript inference reference](https://huggingface.co/docs/huggingface.js/en/inference/classes/InferenceClient)

Google's current Python SDK uses `google.genai.Client(api_key=...)`; the old `google.generativeai.configure(api_key=...)` remains a separately attributed package generation. JavaScript's modern `@google/genai` uses the `GoogleGenAI` options object and `apiKey`. Its old `@google/generative-ai` package uses a positional key on `GoogleGenerativeAI`. Default or Vertex credential flows with no literal key, local aliases, and other option values stay quiet. [Google Gemini SDK migration](https://ai.google.dev/gemini-api/docs/migrate) [Gemini API credential configuration](https://ai.google.dev/gemini-api/docs/api-key)

Reusable analyzer prerequisites are stable package/import provenance, the correct SDK method or constructor generation, effective argument selection, and a stable literal origin followed only through supported assignment forms. The fixtures include aliases, a separate stable object, runtime credentials, parameter and require shadowing, locally resolved Python modules, local JavaScript wrappers, effective overrides, and known non-credential arguments. The proposed exact rule IDs are `python-provider-sdk-literal-credential` and `node-provider-sdk-literal-credential`. Their complete candidate path/line sets are in the receipt. Scope can stay narrow while widening raw string-signature coverage remains a separate decision.

## Production static redaction comparison

The archive runs the same static diff entry point used for normal reports, with an exact expected Git head. `python-boto3-hardcoded-credential` reports `redaction/boto/{alpha,beta}.py:8`, and `node-jsonwebtoken-hardcoded-signing-key` reports `redaction/jwt/{alpha,beta}.js:8`. Each paired fixture is a bound call. The credential origins are at line 3. Both exact credential findings omit literal material from their own primary and related locations. The JavaScript detector also protects its overlapping cross-file duplicate finding through the shared range registry. The existing Python Boto3 detector masks its own excerpts but does not pass those origins to that shared registry. In the archive, its overlapping `duplicate-code-block-cross-file` at `redaction/boto/beta.py:1–9`, with a related `redaction/boto/alpha.py:1–9`, retains the synthetic content in `location.snippet` and `relatedLocations[].snippet` in the JSON report. CLI stdout and stderr carry no sentinel values. The archive also retains synthetic content for duplicate Anthropic and Gemini fixtures with no recognized credential finding. Receipts store only identities, locations, field names and booleans. The generator guarantees distinct sentinels cannot be mistaken for substrings of each other.

A production candidate should add the sensitive literal origin ranges on recognized SDK matches so independently generated overlapping excerpts, including deduplication output, are also cleared. The candidate replay asserts absence from the full serialized report, in addition to exact findings and primary excerpt checks. `--require-comparator-redaction` verifies that behavior for the existing Boto3 and JWT comparators alone, without requiring the proposed new SDK rules.

```bash
export PATH="/workspace/audit-runtime/test-tools/node_modules/@ast-grep/cli-linux-x64-gnu:$PATH"
python3 /workspace/audit-runtime/supervise.py --timeout 55 -- \
  python3 docs/semgrep-audit/sdk-credential-provenance/replay_sdk.py \
  /workspace/audit-runtime/verified-clis/python-hashability-focused-84ea1e2d \
  /workspace/semgrep-rules "$CHECKPOINT_WORKTREE" \
  --checkpoint "$CHECKPOINT_SHA" --receipt "$RECEIPT"
```

With a matching test-built integrated CLI, add `--candidate` to assert both provider rules. The `--python-rule` and `--javascript-rule` flags accept integrated names if they differ from the proposed IDs.
