# Scoped digest size policy

Set `artifactChecks.digestMinimum256Paths` to protocol or compliance source
globs that require at least 256 digest output bits. Select the applicable
source paths and leave checksum-only files outside the scope. This rule
recognizes 224-bit SHA selections and is inactive by default.

```yaml
artifactChecks:
  digestMinimum256Paths:
    - 'src/protocol/**'
```

The replay runs the native static CLI with the policy absent and with explicit
globs. It scans the same independent controls under both included and excluded
paths. Controls cover library ownership, lookalikes, larger digests, valid PHP
HMAC calls, a PHP HMAC call missing its key, and Python's
`usedforsecurity=False` option. Findings retain the digest-selection location
and omit the original snippet.

```sh
python3 docs/semgrep-audit/digest-size-policy/replay.py \
  target/debug/autoreview /path/to/semgrep-rules \
  --output /tmp/digest-size-policy.json
```

The five pinned fixture files produce 17 findings with seven more in the
independent controls. The pinned PHP HMAC calls omit the required key. The
pinned Ruby fixture imports `digest`, so the four `Digest::SHA224` calls
report. The OpenSSL calls in that fixture require direct library or resolved
load provenance, which the independent controls exercise. Dynamic algorithm
selection, runtime security context, transitive Ruby loads, and binding
shapes outside the replay remain open.
