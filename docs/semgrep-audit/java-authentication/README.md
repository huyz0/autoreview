# Java authentication provenance

The replay uses one built AutoReview CLI for pinned source diffs and
independent controls. It analyzes the sources statically.

```sh
python3 docs/semgrep-audit/java-authentication/replay.py \
  target/debug/autoreview /path/to/semgrep-rules
```

- The Auth0 check follows bound servlet request values through JWT decoding
  into an authenticated Spring Security principal. The pinned decode-only
  sample has no authenticated principal at the sink. Independently modeled
  credential flows match, while earlier verification, display-only use,
  unrelated inputs, and unauthenticated token construction stay quiet.
- The JNDI check reads the resolved local environment used by the directory
  context. A stock LDAP factory, an LDAP endpoint, a configured principal,
  and effective anonymous authentication establish the finding. The pinned
  environment argument does not prove those settings. Intentional anonymous
  access without a principal, a later authenticated configuration, and an
  escaped environment stay quiet.
- The MD5 check follows the bound digest into the password argument of a
  Spring Security user. The pinned source uses an application-defined setter.
  Independent Commons Codec and Java MessageDigest password cases match.
  SHA-256, a weak digest in the username slot, and standalone digests stay
  quiet.

[Exact findings and hashes](candidate.json)
