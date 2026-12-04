# Scoped SDK and toolchain settings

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

## Toolchain settings

`artifactChecks.claudeProviderEndpoints` selects Claude project settings
files with repository-relative `paths` and supplies exact `allowedEndpoints`.
The rule checks effective `ANTHROPIC_BASE_URL` and `OPENAI_BASE_URL` URL
values in the `env` object of selected `.claude/settings.json` or
`.claude/settings.local.json` files.

`artifactChecks.ideRelativeExecutables` selects `.vscode/settings.json`
files with repository-relative `paths`. Use `approvedPaths` for exact
workspace-relative tools approved in the selected scope. The rule checks
known PHP, Python, terminal and ESLint settings. The last declaration of an
identical JSON property determines its setting.

The raw toolchain fixtures use generic settings filenames. The replay also
places them under the applicable tool directories. The Claude adaptation
removes fixture marker comments for strict JSON and preserves line numbers.
The receipt records the individual fields that report. Independent controls
check approved values, excluded paths, and duplicate property behavior.

```sh
python3 docs/semgrep-audit/ai-safety-settings/replay.py \
  /path/to/autoreview /path/to/semgrep-rules \
  --receipt /tmp/ai-safety-settings.json
```

The replay checks both policy states, unchanged pinned definitions and examples,
selected and excluded paths, current and legacy Gemini, inherited settings,
unknown options, supported model selection, SDK ownership and toolchain policy scopes.
