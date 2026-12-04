# OpenAI Chat Completions instructional role fixtures

Audit base and verified executable archive `5f7c4278ce1db30b60b6dcec833c62232ae43983`. CLI SHA-256 `ccec23c568124c82f9e99b1f54f33705fd87182dfc3ff72e81919de4ca95a33d`. The runner stages exact fixtures and definitions from Semgrep `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. It parses only source. No SDK, fixture application, or provider request runs.

| Definition | Raw positives | Raw clean | Archive instruction finding |
| --- | --- | --- | --- |
| `ai/ai-best-practices/openai-missing-system-message/openai-missing-system-message-js.yaml` | :5 | :13 | No matching rule. |
| `ai/ai-best-practices/openai-missing-system-message/openai-missing-system-message-python.yaml` | :6, :14 | :24, :33 | No matching rule. |

The pins select a literal message sequence with at least one user role and no syntactic system role. They do not establish SDK ownership, model support, or nonempty content. Native rules supply separate calibration. The policy-off replay has no exact findings. Enabling `openAiChatCompletionBudget` reports `openai-chat-completion-output-budget-required` on raw JavaScript :5 and :13 and raw Python :6, :14, :24 and :33. It also reports at `calibration/imported_esm.mjs:4`, `calibration/named_ts.ts:4`, and `calibration/async_requests.py:5`, whose supported instructional roles are present. Enabling only scoped `aiSdkAttribution` reports `openai-responses-safety-identifier-required` at `responses/probe.mjs:5` and `responses/probe.py:5`, both of which already supply instructions. No checks were skipped.

## Selected-role evidence

A repository can require a nonempty instruction for selected stock Chat Completions operations. Both the application role and accepted message roles should be explicit. OpenAI documents developer messages as the newer-model instruction mechanism. A current developer message can meet that role when supported by the model. An earlier system message is appropriate for older surfaces that use it. Omission can be intentional in utility calls. Nonempty content establishes a presence contract and does not establish prompt quality or authorization. [Chat Completions API role and content contract](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create)

| Scoped source | Candidate absent or definitively blank | Proven supplied | Unresolved or outside policy |
| --- | --- | --- | --- |
| `selected/proved-chat.cjs` | :7, :8 | :9 | :14 uses custom transport and :15 supplies opaque request options. |
| `selected/chat.mjs` | :9, :12 | :10, :13 | :11 can replace messages from runtime options. :14 lacks a known user message and is outside the pinned shape. |
| `selected/chat.ts` | :11 | :12 | :13 is a typed but runtime-supplied array. |
| `selected/proved_chat_requests.py` | :6, :7, :13 | :8 | :9 has an unknown role. |

The repository-local Python SDK lookalike and utility greetings outside the selected paths stay quiet. The original CommonJS control passes a shared `user` object to an unbound receiver, and the original Python control uses a mutable module-level dictionary. Both cases remain unresolved. The detector requires a proved user turn and accepts system or developer roles as instruction candidates. It recognizes nonblank text and supported nonempty text parts. The policy does not prove that the selected model accepts a particular role.

Native `openai-chat-system-instruction-required` reuses stock SDK ownership and follows bounded private request and message declarations. A trailing JavaScript spread can replace messages, and Python keyword unpacking requires unambiguous literal keys. Custom transports, body overrides, dynamic collections, gateway semantics, reusable external templates, and model compatibility remain unresolved. The exact candidate replay reported the three pinned positives and eight authored cases only when the selected-path policy was active. The original budget and attribution calibration was reproduced, with zero analysis coverage skips. [Candidate receipt](candidate.json)

## Responses is separate

Responses supports top-level `instructions`, as well as a broader `input` item contract. The Responses fixtures cover direct instructions, an explicit developer input item, and a follow-up using `previous_response_id`. Previous top-level instructions do not carry to the next response through `previous_response_id`. The current attribution check only tests the configured identifier. Apply a distinct Responses policy if needed, with API-specific conversation and prompt-template provenance. [Responses API instructions and previous response semantics](https://developers.openai.com/api/reference/resources/responses/methods/create)

```bash
source /workspace/audit-runtime/conformance-env.sh
export AUTOREVIEW_TYPESCRIPT_MODULE=/workspace/audit-runtime/test-tools/node_modules/typescript
export PATH=/workspace/audit-runtime/node22/bin:$PATH
python3 /workspace/audit-runtime/supervise.py --timeout 70 -- \
  python3 docs/semgrep-audit/openai-chat-system-role/replay.py \
  /workspace/audit-runtime/verified-clis/android-hugo-kubernetes-5f7c4278 \
  /workspace/semgrep-rules
```

Pass the test-built candidate executable and add `--candidate-sha "$CHECKPOINT"` to verify the instruction policy.
