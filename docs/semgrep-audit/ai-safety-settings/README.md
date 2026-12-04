# Scoped SDK safety settings

Configure `artifactChecks.aiSafetySettingScopes` when a deployment requires
an explicit provider setting for models known to support it. Each scope selects
source `paths`, a `provider` and exact `models`.

```yaml
artifactChecks:
  aiSafetySettingScopes:
    - paths:
        - services/chat/**
      provider: cohere
      models:
        - command-a-03-2025
```

The scope is opt-in. AutoReview reports omission of the Cohere chat safety mode,
Gemini safety settings, or the Mistral chat safe prompt option on resolved
JavaScript, TypeScript, and Python SDK calls. Gemini legacy model-level settings
satisfy the explicit-setting requirement. Unknown receiver ownership, models,
request options, overrides and cached settings can prevent the check from
establishing an omission. The policy checks the presence of a setting.
Provider defaults, actual setting values and moderation outcomes require
separate evidence.

```sh
python3 docs/semgrep-audit/ai-safety-settings/replay.py \
  /path/to/autoreview /path/to/semgrep-rules \
  --receipt /tmp/ai-safety-settings.json
```

The replay checks both policy states, unchanged pinned definitions and examples,
selected and excluded paths, current and legacy Gemini, inherited settings,
unknown options, supported model selection and SDK ownership.
