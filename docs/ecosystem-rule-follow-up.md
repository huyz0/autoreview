# Additional ecosystem contract qualification

This ledger tracks 20 candidates beyond the [first 80 rules](ecosystem-rule-roadmap.md). Each fixture compares a regression and a passing control in the same resolved version and environment. The evidence replay omits one deciding fact to verify partial coverage. Run standard builds, linters, validators and runtime probes in independent jobs. Attribute diagnostics they own and retain only the additional consequence AutoReview can prove. The [evidence format](ecosystem-contract-evidence.md) binds observations to the effective profile and reviewed revisions.

| Candidate | Contract | Deciding proof and passing control | Status |
| --- | --- | --- | --- |
| J21 | Spring retry in rollback-only transaction | Compare transaction identity at retry and the committed row. A fresh transaction per attempt commits the same write after the same failure. | Qualifying |
| J22 | Reactor `groupBy` stalls under bounded consumption | A controlled input opens more groups than downstream subscribes to and stalls. A consuming configuration completes the same input. | Pending |
| J23 | Rollback-only Spring test misses a required commit effect | The passing test never observes the application's required commit outcome. A control that commits exercises and asserts it. | Pending |
| J24 | Avro reader interpretation changes despite compatibility | Pinned compatibility accepts the contract change. The deployed old reader observes a different meaning for a supported value. A compatible mapping preserves it. | Pending |
| J25 | Virtual-thread fan-out exceeds a downstream budget | At the same workload the new fan-out exceeds the declared admission or wait budget. Bounded admission meets it. | Pending |
| K21 | `stateIn` replay drives a stale decision | Resubscription sees an old value and acts on it before a current value arrives. A freshness gate or effective reset policy prevents the action. | Pending |
| K22 | Channel cancellation retains an undelivered resource | The same resource was accepted and remains unclaimed after cancellation. Its configured undelivered handler releases it in the passing control. | Pending |
| K23 | Room migration breaks a stored invariant despite schema validation | Both migrations pass Room's schema validation. The compatible migration converts legacy time units so the version-two reader gets the required value. | Qualifying |
| K24 | Compose restored state repeats a one-shot action | Recreation replays a consumed action. A passing control restores the durable state and keeps the action consumed. | Pending |
| K25 | Kotlin Multiplatform publication loses a supported consumer variant | A pinned supported consumer resolves from a released repository. A passing artifact exposes the required target variant and behavior. | Pending |
| G21 | Informer deletion tombstone misses cleanup | The actual cache emits a tombstone for the required object. A handler that recognizes the tombstone performs the required cleanup. | Qualifying |
| G22 | Pooled buffer reuse overwrites an escaping slice | A subsequent checkout mutates the same backing array while a reader still owns the slice. A copied or separately owned result stays stable. | Pending |
| G23 | gRPC retry repeats a committed effect | The first server attempt commits, then its response fails, and the retry repeats the effect. Stable deduplication preserves one effect. | Pending |
| G24 | HTTP middleware wrapper loses streaming flush | Flush is missing through the effective wrapper, and the client observes the first event too late. Preserving the capability meets the declared budget. | Pending |
| G25 | Compressed-byte limit leaves decoded route input over budget | A real request stays under the wire cap and exceeds the decoded budget. A reachable decoded cap rejects it. Compare with the existing decompression rule at the resolved site. | Pending |
| R21 | Tokio missed ticks breach a catch-up policy | A paused-clock delay sends more catch-up ticks than the workload contract permits. The passing policy satisfies the same replay. | Pending |
| R22 | Tower polls one service and calls another | The same request reaches an instance that did not acquire readiness and fails. Poll and call the same instance in the passing control. | Qualifying |
| R23 | Bounded Tokio channel feeds unbounded spawned work | Channel occupancy stays bounded but in-flight work breaches the workload budget. Bounded workers meet it. | Pending |
| R24 | reqwest client lifetime defeats connection reuse | Identical traffic exceeds the connection or handshake budget. A shared client meets it under the same server configuration. | Pending |
| R25 | Shutdown completes before the telemetry exporter drains | The service reports successful shutdown with accepted records pending. A bounded drain in the proper order exports them. | Pending |
