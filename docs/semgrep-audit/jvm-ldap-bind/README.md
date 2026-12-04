# JNDI LDAP bind configuration in Java and Kotlin

Run the native replay with a built AutoReview CLI and the pinned Semgrep rules
checkout.

```sh
python3 docs/semgrep-audit/jvm-ldap-bind/replay.py \
  target/debug/autoreview /path/to/semgrep-rules
```

The replay checks two raw upstream fixtures and independent Java and Kotlin
controls in a static diff. The native checks identify a configured principal
under anonymous authentication and an explicitly empty password under simple
authentication. Each finding links the directory context construction to its
effective setting. Intended anonymous access, a later replacement credential,
and a missing credential with unknown defaults stay quiet.

The raw fixtures use environment parameters with unknown LDAP provider,
principal, and credential settings. Native analysis requires those bindings,
so both mappings remain partial. Shared state and delegated construction
require additional evidence.

[Exact findings and fixture hashes](candidate.json)
