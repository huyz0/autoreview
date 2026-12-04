# Node application policies

The static replay covers five definitions from the Semgrep rules pin in the
parity ledger. It reads the pinned fixture objects and runs AutoReview against
temporary Git diffs. The JavaScript fixtures are never executed.

```sh
python3 docs/semgrep-audit/node-application-policies/replay.py \
  target/debug/autoreview /path/to/semgrep-rules
```

- The directory-listing fixture matches the Express registration at line 19.
  Line 12 calls a previously initialized listing from a raw Node HTTP server.
  This path remains outside the implemented Express registration model. The
  body-parser registration at line 24 is clean.
- The original JWT fixture has an unbound application receiver and duplicate
  block-scoped declarations. The replay retains it and also stages a copy with
  an Express receiver and renamed duplicate declarations. The adapted
  positives match at lines 6 and 14. The two supplied-callback registrations at
  lines 20 and 29 are clean.
- The raw Argon2 fixture matches the two Argon2i selections at lines 32 and
  47. Both annotated Argon2id cases remain clean.
- The raw Sequelize fixture assigns `module.exports` several times and uses
  loopback hosts throughout. The replay also splits it into standalone CLI
  configurations with a package manifest. Replacing the host with a reserved
  example hostname exercises the remote policy. The PostgreSQL profiles with
  omitted or false TLS match. The original loopback profile, MySQL and MariaDB
  profiles, and both TLS-enabled PostgreSQL profiles remain clean.
- The raw AES-GCM fixture matches the literal constructor at line 25. The
  replay also binds the algorithm string to a local constant, which makes
  the other positive at line 10 traceable. All four original clean controls
  stay quiet. The selected policy calls for a constructor declaration
  even when a separate assertion checks the input length.

The independent controls cover literal and stable local listing directories,
approvals by exact mount and directory, an implicit root mount, import-bound
routers and functions, revocation callback omission and null, explicit
callbacks, ambiguous option construction, shadowed names and out-of-scope
paths. The Argon2 controls cover imported named and namespace APIs,
explicit Argon2id and library defaults, duplicate keys, escaped or modified
options, shadowing, and excluded files. The PostgreSQL controls cover direct
constructors, absent and false TLS, explicit TLS, local hosts, connection
strings, dynamic settings, unrelated dialects and shadowed constructors. The
AES-GCM controls also check explicit options, an unrelated receiver, local
rebinding, a shadowed constructor, a different cipher and excluded paths.
The policy-off replay is clean for all five IDs. The captured receipt
records all exact findings, the detector and fixture hashes, and the binary
digest.
