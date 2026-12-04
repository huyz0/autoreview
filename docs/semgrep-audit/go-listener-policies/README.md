# Go listener policy replay

This replay checks three detectors from
`semgrep/semgrep-rules@a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`
through the native static CLI. It copies the exact upstream definitions and
fixture content by pinned Git object and records their hashes and marker
locations. The fixture code is only scanned.

```sh
python3 docs/semgrep-audit/go-listener-policies/replay.py \
  target/debug/autoreview /path/to/semgrep-rules \
  --output /tmp/go-listener-policies.json
```

| Upstream rule | Native rule | Scope |
| --- | --- | --- |
| `avoid-bind-to-all-interfaces` | `go-listener-wildcard-bind` | `artifactChecks.goExplicitListenerBindPaths` |
| `use-tls` | `go-http-listener-requires-tls` | `artifactChecks.goListenerTlsPaths` |
| `grpc-server-insecure-connection` | `go-grpc-listener-requires-tls` | `artifactChecks.goListenerTlsPaths` |

The replay checks exact rule IDs and source lines with both policies off, each
policy on independently, and both policies on. It includes a copy of the
controls outside both path scopes. The gRPC positive also requires related
locations for the TCP listener and the serving call. The CLI workspace suite
also checks targeted rule replay for each rule in isolation, with its snapshot
policy absent and present.

- Both pinned wildcard binds report at lines 10 and 19. The pinned explicit
  address at line 28 stays quiet. The native rule also reports on a stock TLS
  listener with a package constant IPv6 wildcard. It requires a resolved TCP
  network and address. Runtime-computed addresses, unrecognized service names,
  and wrappers remain unverified.
- The pinned stock HTTP call reports at line 16. Its fixed fixture still
  carries a positive marker at line 16, where the source calls
  `ListenAndServeTLS`. That fixture is a clean control for the native rule.
  The scoped HTTP rule also reports with a dynamic address. Bound TLS and
  shadowed package receivers stay quiet.
- The raw gRPC positive at line 17 has no declaration for `lis` and stays
  quiet along with the five pinned clean markers. The independent positive
  passes a known non-loopback TCP listener directly to the constructed stock
  server. The controls exercise server credentials, TLS listeners, loopback
  transport, unresolved options, reassigned listeners, and another server
  receiver. Native analysis requires direct top-level declarations and an
  unaliased handoff. Indirect wiring and credentials passed through unknown
  options remain unverified.

These settings express repository intent for files that require a specific bind
interface or application-side TLS. Automatic evaluation of ingress topology and
external TLS termination remains open.
