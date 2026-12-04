# Python authenticated ciphertext and TLS cipher policies

This replay uses one built AutoReview CLI for the exact upstream fixtures,
independent controls, and policy-off checks. It analyzes the Python sources
statically.

```sh
python3 docs/semgrep-audit/python-crypto-policies/replay.py \
  target/debug/autoreview /path/to/semgrep-rules
```

- The two pinned CBC positives create ciphertext without returning it.
  The replay keeps the original files and stages copies that return the
  ciphertext at line 15. Those two returns report under the selected policy.
  The clean examples return the ciphertext and tag together in the adapted
  copies. The unmodified files stay quiet.
- The TLS fixture selects suites outside the configured list at line 8.
  Its `get_ciphers` call stays quiet. An independent pair of overlapping
  scopes verifies that a suite must be approved in every matching scope.
- The independent controls cover aliased stock cryptography, PyCryptodome and
  SSL APIs, a standalone return, paired and wrapped ciphertext, GCM, mismatched
  transform receivers, symbolic cipher expressions, and path exclusion.
  Both new IDs stay quiet when the policies are disabled.

[Exact findings and hashes](candidate.json)
