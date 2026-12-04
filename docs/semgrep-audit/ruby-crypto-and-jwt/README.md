# Ruby signed payloads and digest selection

The replay reads four exact fixture objects from the Semgrep rules pin and
compares native findings by rule, path, line, and related location. It analyzes
the fixture diffs statically.

```sh
python3 docs/semgrep-audit/ruby-crypto-and-jwt/replay.py \
  target/debug/autoreview /path/to/semgrep-rules
```

- The pinned JWT credential case reports the signing call at line 6 and links
  to the password claim at line 5. The sibling rule's arbitrary payload
  parameter at line 5 has no proved credential field. Both ordinary payload
  controls stay clean.
- The pinned SHA-1 and MD5 files contain digest helpers and an HMAC operation.
  The native signature rule requires a bound signing receiver, so the raw
  fixtures stay quiet. Separate static controls report SHA-1 at an RSA
  signature, MD5 at a signature on a locally initialized RSA key, and SHA-1
  at an X.509 certificate signature.
- The independent JWT controls cover a stable nested credential claim and a
  direct literal credential claim. The report omits the synthetic value.
  Ordinary claims, empty or redacted values, duplicate keys, unknown spreads,
  escaped payloads, verification, and shadowed namespaces stay quiet.
- The signing controls keep SHA-256, unrelated digests, HMAC, legacy
  verification, dynamic digest values, and unknown signer receivers quiet.

Unknown payload contents, runtime overrides, and unmodeled signer origins
remain open. The [receipt](candidate.json) records the fixture hashes and
observed locations.
