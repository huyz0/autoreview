# Anthropic and Gemini system instruction options

The audit base and verified archive are `0de360f4d1dfd4944232a13b7468ef44e3efd4df`. The test-built CLI SHA-256 is `2f5c2af021485baa9cabf8300c560e4d0ce2dd4f8e24e6d6a326d8e7cfae8d60`. The replay stages exact fixture and definition bytes from `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. The SDK imports and requests are parsed as source. The runner never imports provider SDKs, executes fixtures, or calls a provider.

| Pinned rule under `ai/ai-best-practices/` | Raw positive | Raw clean | Archive verdict |
| --- | --- | --- | --- |
| `anthropic-missing-system-prompt/anthropic-missing-system-prompt-javascript.yaml` | :7 | :14 | No mapped native ID |
| `anthropic-missing-system-prompt/anthropic-missing-system-prompt-python.yaml` | :6 | :13 | No mapped native ID |
| `gemini-missing-system-instruction/gemini-missing-system-instruction-javascript.yaml` | :6 | :11 | No mapped native ID |
| `gemini-missing-system-instruction/gemini-missing-system-instruction-python.yaml` | :4, :7 | :13, :19 | No mapped native ID |

The archive models mandatory budget and configurable user attribution for bound Anthropic calls and detects a narrow unbounded Python generation loop. None checks these instruction fields. Unmodified pins and all authored system-option cases were quiet for those exact IDs. The adjacent baseline found `anthropic-messages-missing-max-tokens` at `comparators/budget.py:5` and `python-ai-sdk-call-in-loop-without-exit` at `comparators/loops.py:7,12`. Enabling the existing attribution policy only for `policy-probe/` adds `anthropic-messages-user-id-required` at `policy-probe/anthropic.js:4` and `policy-probe/anthropic_requests.py:5`. Attribution policy off leaves those files quiet, while the mandatory budget and loop checks still run. The archived CLI has no system-policy setting to enable.

## Effective SDK options

| SDK surface | Initial scoped evidence | Controls |
| --- | --- | --- |
| Anthropic JS `@anthropic-ai/sdk` and Python `anthropic.Anthropic`/`AsyncAnthropic` Messages | `messages.create` takes top-level `system` in the request object or keyword arguments. Selected calls omit it or explicitly supply empty text or a zero-length block list. | Stable literal options and proven spreads/unpacks supply a role. In JavaScript a later static empty key overrides an earlier instruction, whereas later unknown options leave the field unresolved. Python duplicate keyword unpacking raises instead of overriding. User-visible turns and transport options do not establish the pinned top-level field. |
| Legacy Gemini JS `@google/generative-ai` | A bound `GoogleGenerativeAI` client accepts model options in the first `getGenerativeModel` argument, including `systemInstruction`. | An explicitly selected persisted model inherits the builder instruction on generation. The second argument is transport request options. An unrelated same-named client or opaque spread supplies insufficient ownership. |
| Legacy Gemini Python `google.generativeai` | `GenerativeModel` accepts `system_instruction` as a keyword or as positional argument six in v0.8.5. | A keyword, stable private options mapping or sixth positional argument can provide the instruction. The resulting model retains the instruction when generating. A cached model may carry configuration outside the snapshot. |
| Current Gemini JS `@google/genai` and Python `google.genai` | `GoogleGenAI.models.generateContent` uses `config.systemInstruction`. `Client.models.generate_content` and its async counterpart use `config.system_instruction`, with dict or stock typed config as applicable. | A populated config is clean. Calls with omitted or empty known config are candidates within selected scope. Unknown config and caches require separate provenance. Current chat settings depend on the specific SDK version and API. |

[Anthropic Messages request](https://platform.claude.com/docs/en/api/messages/create) · [Gemini SDK migration guide](https://ai.google.dev/gemini-api/docs/migrate) · [Gemini legacy Python v0.8.5 model constructor](https://github.com/google-gemini/generative-ai-python/blob/v0.8.5/google/generativeai/generative_models.py) · [Gemini legacy JavaScript v0.24.1 model source](https://github.com/google-gemini/generative-ai-js/blob/v0.24.1/src/models/generative-model.ts)

The current JavaScript chat control inherits the chat config when the request config is omitted, but an explicit empty object replaces the inherited config under the v1.31.0 nullish fallback. Current Python's checked implementation uses truthiness and inherits the chat config for an empty dictionary. A typed config object and other SDK versions need their own proof. [Gemini JS v1.31.0 chat source](https://github.com/googleapis/js-genai/blob/v1.31.0/src/chats.ts) · [Gemini Python chat source](https://github.com/googleapis/python-genai/blob/main/google/genai/chats.py)

## Expected selected-role cases

These locators are candidate expectations. There is no runtime instruction coverage in the archived CLI.

- Anthropic JavaScript has absent or empty values at `selected/anthropic.js:11,13,14,16` and proven values at :12 and :15. The dynamic spread at :20 and parameter-shadowed client at :24 are quiet. Python has absent or empty values at `selected/anthropic_requests.py:9,11,12,16` and proven values at :10 and :14. Lines :20 and :23 are unresolved or unbound.
- Legacy JavaScript has candidate model-builder options at `selected/gemini_legacy.js:10,12`. The stable builder at :11 is clean. Python's candidate builders are `selected/gemini_legacy.py:7,13` with generation at :8 and :14. Its keyword, positional and unpacked instructions at :9, :11 and :16 are clean. The SDK or cache external cases remain unresolved.
- Current JavaScript direct requests at `selected/gemini_modern.js:9,11,12` and Python `selected/gemini_modern.py:11,13,14,23` are candidate generation sites. JavaScript chat at :17 also replaces inherited instructions under the verified v1.31.0 behavior. The omitted chat config at JavaScript :16 and Python :18 inherits. Python's empty chat dictionary at :19 also inherits under the checked implementation.
- The `utility/` requests stay quiet outside the selected role. Policy off is expected to leave all system-option sites quiet.

## Repository scope and reusable analyzer facts

Use repository-selected roles and source paths with explicit requirements for nonempty system instructions. A routine greeting or classified utility request can intentionally omit them. A nonempty value establishes only the policy's presence condition. The coverage does not establish safety, authorization, prompt quality or provider-side configuration. Preserve the distinction between absent, definitively empty, supplied and unresolved. Discarded guards, dynamic options, cache, gateways, custom wrappers and unproved SDK versions remain unresolved. Template and actual production role cannot be derived from a call-site name alone.

Reuse the stock constructor and member ownership from `ai_output_budget::node_request` and Python's `sdk_initializer`, with mutation/shadowing checks. Extend the option-facts layer only for the proven provider and version. JavaScript object construction order and Python keyword argument binding have separate semantics. Expose concrete related locations for the effective option origin and any model-builder or chat configuration used. Use exact import aliases and an existing repository scope mechanism similar to `artifactChecks.aiSdkAttribution`. SDK schema migration and provider-owned cache settings are prerequisites for broader automatic claims.

```bash
source /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 70 -- \
  python3 docs/semgrep-audit/ai-system-instructions/replay.py \
  /workspace/audit-runtime/verified-clis/schedule-batch-django-mail-0de360f4 \
  /workspace/semgrep-rules
```
