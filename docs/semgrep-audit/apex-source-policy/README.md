# Apex source policies

Select managed-package source that should avoid new global APIs and classes
that require an explicit sharing mode in `.autoreview/config.yaml`.

```yaml
artifactChecks:
  apexNoGlobalPaths:
    - 'force-app/main/default/classes/internal/**'
  apexExplicitSharingPaths:
    - 'force-app/main/default/classes/**'
  apexNamedCredentials:
    - paths:
        - 'force-app/main/default/classes/callouts/**'
      hosts:
        - 'service.example.invalid'
```

The visibility policy reports actual declaration modifiers. The sharing
policy reports Apex class declarations with an omitted sharing mode. Resolved
Salesforce exception subclasses and known test code stay quiet. The rule
checks the declaration, while the chosen mode, package API contract, and
runtime caller determine the effective behavior.

The callout policy checks a resolved Salesforce HTTP request sent to an exact
configured host with an explicit Authorization header. It follows supported
straight-line request setup and stable header names. Findings redact the
header value and endpoint. Named Credential matching at deployment, runtime
destinations, request wrappers, and interprocedural flow require more evidence.

```sh
python3 docs/semgrep-audit/apex-source-policy/replay.py \
  target/debug/autoreview /path/to/semgrep-rules \
  --output /tmp/apex-source-policy.json
```

The replay scans four pinned fixtures and independent controls with the
policies enabled separately, enabled together, and disabled. It covers
nested classes, literal lookalikes, annotated test code, a platform exception,
a same-directory exception lookalike, and copies outside the configured paths.
Callout controls include a configured host, a lookalike host, a Named Credential
endpoint, distinct requests, unknown request mutation, and an emptied header.
