# Semgrep registry and engine option policies

Use `artifactChecks.semgrepAuthoring` to apply the target registry's CWE
policy and the option names accepted by the engine used for selected YAML
rule paths.

```yaml
artifactChecks:
  semgrepAuthoring:
    - paths:
        - rules/registry/**/*.yaml
      disallowedCweIds:
        - 320
      allowedOptionKeys:
        - constant_propagation
        - symbolic_propagation
```

The CWE check compares numeric IDs in scalar or list metadata. The option
check compares exact keys in a rule's `options` mapping. An omitted option
allowlist leaves the option check disabled. An empty list rejects every
explicit option. Overlapping scopes combine their declared IDs and keys.
Tagged or ambiguous mappings require separate evidence.

The replay extracts the validation lists from the pinned rule definitions
and checks the unchanged upstream fixtures. It also checks overlapping
scopes, exact identifier and option matching, empty allowlists, tagged
and ambiguous YAML, policy-off behavior and excluded paths.

```sh
python3 docs/semgrep-audit/semgrep-registry-options/replay.py \
  /path/to/autoreview /path/to/semgrep-rules \
  --receipt /tmp/semgrep-registry-options.json
```
