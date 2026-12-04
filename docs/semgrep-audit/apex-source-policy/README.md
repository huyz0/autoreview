# Apex source policies

Select managed-package source that should avoid new global APIs and classes
that require an explicit sharing mode in `.autoreview/config.yaml`.

```yaml
artifactChecks:
  apexNoGlobalPaths:
    - 'force-app/main/default/classes/internal/**'
  apexExplicitSharingPaths:
    - 'force-app/main/default/classes/**'
```

The visibility policy reports actual declaration modifiers. The sharing
policy reports Apex class declarations with an omitted sharing mode. Resolved
Salesforce exception subclasses and known test code stay quiet. The rule
checks the declaration, while the chosen mode, package API contract, and
runtime caller determine the effective behavior.

```sh
python3 docs/semgrep-audit/apex-source-policy/replay.py \
  target/debug/autoreview /path/to/semgrep-rules \
  --output /tmp/apex-source-policy.json
```

The replay scans both pinned fixtures and independent controls with the
policies enabled separately, enabled together, and disabled. It covers
nested classes, literal lookalikes, annotated test code, a platform exception,
a same-directory exception lookalike, and copies outside the configured paths.
