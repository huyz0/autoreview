# C format operands and derived-key cleanup

Run the native replay with a built AutoReview CLI and the pinned Semgrep rules
checkout.

```sh
python3 docs/semgrep-audit/c-libc-provenance/replay.py \
  target/debug/autoreview /path/to/semgrep-rules
```

The replay checks three raw upstream fixtures and independent controls in a
static diff. Both formatting findings must link to the actual argument
parameter of the C program's entry point. A fixed format with the same process
argument in a data slot stays quiet. The key-clear finding links an ordinary
terminal zeroing call to the OpenSSL derivation that produced the local key.
An explicit wipe and ordinary buffer initialization stay quiet.

The pinned format examples use an unbound argument name or use a helper whose
caller does not establish process-argument provenance. The pinned zeroing
example does not establish local derived key provenance. These scopes remain
partial. Buffer copies, helper forwarding, wider key producers, and
nonlocal cleanup paths require additional evidence.

[Exact findings and fixture hashes](candidate.json)
