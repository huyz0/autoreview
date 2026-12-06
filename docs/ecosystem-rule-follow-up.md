# Additional ecosystem contract qualification

This ledger records the disposition of 20 candidates beyond the [first 80 rules](ecosystem-rule-roadmap.md). Each fixture compares a regression and a passing control in the same resolved version and environment. The evidence replay omits one deciding fact to verify partial coverage. Run standard builds, linters, validators and runtime probes in independent jobs. Attribute diagnostics they own and retain only the additional consequence AutoReview can prove. The [evidence format](ecosystem-contract-evidence.md) binds observations to the effective profile and reviewed revisions.

| Candidate | Contract | Deciding proof and passing control | Status |
| --- | --- | --- | --- |
| J21 | Spring retry in rollback-only transaction | Compare transaction identity at retry and the committed row. A fresh transaction per attempt commits the same write after the same failure. | Batch 16 · `java-spring-retry-reuses-rollback-only-transaction` |
| J22 | Reactor `groupBy` stalls under bounded consumption | A controlled input opens more groups than downstream subscribes to and stalls. A consuming configuration completes the same input. | Batch 17 · `java-reactor-bounded-group-consumption-stalls` |
| J23 | Rollback-only Spring test misses a required commit effect | The passing test never observes the application's required commit outcome. A control that commits exercises and asserts it. | Batch 18 · `java-spring-test-rollback-hides-required-commit-effect` |
| J24 | Avro reader interpretation changes despite compatibility | Pinned compatibility accepts the contract change. The deployed old reader observes a different meaning for a supported value. A compatible mapping preserves it. | Batch 19 · `java-avro-compatible-schema-changes-legacy-reader-meaning` |
| J25 | Virtual-thread fan-out exceeds a downstream budget | At the same workload the new fan-out exceeds the declared admission or wait budget. Bounded admission meets it. | Batch 20 · `java-virtual-thread-fan-out-exceeds-downstream-budget` |
| K21 | `stateIn` replay drives a stale decision | Resubscription sees an old value and acts on it before a current value arrives. A freshness gate or effective reset policy prevents the action. | Batch 18 · `kotlin-state-in-replay-drives-stale-resubscription-decision` |
| K22 | Channel cancellation retains an undelivered resource | The same resource was accepted and remains unclaimed after cancellation. Its configured undelivered handler releases it in the passing control. | Batch 17 · `kotlin-channel-cancellation-leaves-undelivered-resource-open` |
| K23 | Room migration breaks a stored invariant despite schema validation | Both migrations pass Room's schema validation. The compatible migration converts legacy time units so the version-two reader gets the required value. | Batch 16 · `kotlin-room-schema-valid-migration-breaks-data-invariant` |
| K24 | Compose restored state repeats a one-shot action | Recreation replays a consumed action. A passing control restores the durable state and keeps the action consumed. | Batch 19 · `kotlin-compose-restoration-replays-consumed-action` |
| K25 | Kotlin Multiplatform publication loses a supported consumer variant | A pinned supported consumer resolves from a released repository. A passing artifact exposes the required target variant and behavior. | Batch 20 · Gradle variant resolution |
| G21 | Informer deletion tombstone misses cleanup | The actual cache emits a tombstone for the required object. A handler that recognizes the tombstone performs the required cleanup. | Batch 16 · `go-informer-deletion-tombstone-skips-required-cleanup` |
| G22 | Pooled buffer reuse overwrites an escaping slice | A subsequent checkout mutates the same backing array while a reader still owns the slice. A copied or separately owned result stays stable. | Batch 17 · `go-sync-pool-reuse-overwrites-escaping-bytes` |
| G23 | gRPC retry repeats a committed effect | The first server attempt commits, then its response fails, and the retry repeats the effect. Stable deduplication preserves one effect. | Batch 19 · `go-grpc-retry-duplicates-required-single-effect` |
| G24 | HTTP middleware wrapper loses streaming flush | Flush is missing through the effective wrapper, and the client observes the first event too late. Preserving the capability meets the declared budget. | Batch 18 · `go-http-response-wrapper-blocks-required-stream-flush` |
| G25 | Compressed-byte limit leaves decoded route input over budget | A real request stays under the wire cap and exceeds the decoded budget. A reachable decoded cap rejects it. Compare with the existing decompression rule at the resolved site. | Batch 20 · `go-http-wire-guard-leaves-decoded-route-over-budget` |
| R21 | Tokio missed ticks breach a catch-up policy | A paused-clock delay sends more catch-up ticks than the workload contract permits. The passing policy satisfies the same replay. | Batch 17 · `rust-tokio-interval-catch-up-exceeds-workload-budget` |
| R22 | Tower polls one service and calls another | The same request reaches an instance that did not acquire readiness and fails. Poll and call the same instance in the passing control. | Batch 16 · `rust-tower-forwarded-call-loses-service-readiness` |
| R23 | Bounded Tokio channel feeds unbounded spawned work | Channel occupancy stays bounded but in-flight work breaches the workload budget. Bounded workers meet it. | Batch 18 · `rust-tokio-bounded-channel-spawns-work-over-budget` |
| R24 | reqwest client lifetime defeats connection reuse | Identical traffic exceeds the connection or handshake budget. A shared client meets it under the same server configuration. | Batch 19 · `rust-reqwest-client-lifetime-exceeds-connection-budget` |
| R25 | Shutdown completes before the telemetry exporter drains | The service reports successful shutdown with accepted records pending. A bounded drain in the proper order exports them. | Batch 20 · `rust-telemetry-shutdown-reports-success-with-pending-exports` |

## Batch 16 qualification

[Reproduction and pinned dependencies](../tools/ecosystem-rule-qualification/batch-16/README.md) · [Operation evidence](ecosystem-contract-evidence.md#operation-contract-facts)

| Candidate | Pinned standard checks and overlap | Regression and passing outcomes | Unresolved input |
| --- | --- | --- | --- |
| J21 | OpenJDK 21.0.13 with `-Xlint:all -Werror`, Spring JDBC 6.2.12, H2 2.3.232. Both paths compile. Spring owns `UnexpectedRollbackException`. The AutoReview comparison identifies the failed-attempt transaction still bound to the retry and the missing required commit. | A participating attempt marks the outer transaction rollback-only. The retry shares the bound resource, completes the write call and leaves zero rows after rollback. A fresh attempt survives the same transient fault and leaves one committed row. | The retry's transaction rollback-only state is unavailable. |
| K23 | Room 2.8.4, Android Gradle Plugin 8.13.2, Gradle 8.13, Robolectric 4.16.1 on Android API 35. Android compile and lint pass. Room validates the schema and the declared upgrade path. | Both version-two opens pass validation. The seeded `1700000000` seconds are returned unchanged in the regression. The migration converts the same record and the current reader obtains `1700000000000` milliseconds. | Whether the migrated value satisfies the required invariant is unavailable. |
| G21 | Go 1.27.4, client-go 0.32.1 and golangci-lint 2.15.0 with errcheck, govet and Staticcheck. Vet, lints and the race-enabled fixture pass. The cache owns tombstone generation. | A relist emits `DeletedFinalStateUnknown` for the known key. The plain metadata key function rejects it and the dependent entry remains. The tombstone-aware function resolves the same key and removes the entry. | The effective delete handler's treatment of the tombstone is unavailable. |
| R22 | Rust and Clippy 1.100.1 with `-D warnings`, Tower 0.5.3, Tokio 1.54.1. Both paths compile. `rust-tower-calls-clone-after-ready-on-original` owns the adjacent typed source case. The new rule requires a resolved dispatch boundary. | The same helper receives an unready clone and Tower rejects its call for lack of readiness. Forwarding the original ready instance through that helper completes the same request. | The identity relationship between the ready and called instances is unavailable. |

[Room compile, migration, and lint job](https://github.com/huyz0/autoreview/actions/runs/47620201547/job/145989330573)

## Batch 17 qualification

[Reproduction and pinned dependencies](../tools/ecosystem-rule-qualification/batch-17/README.md) · [Concurrency boundary evidence](ecosystem-contract-evidence.md#concurrency-boundary-facts)

| Candidate | Pinned standard checks and overlap | Regression and passing outcomes | Unresolved input |
| --- | --- | --- | --- |
| J22 | OpenJDK 21.0.13 with `-Xlint:all -Werror`, Reactor Core 3.7.12 and Reactive Streams 1.0.4. Both group-consumption profiles compile. Reactor enforces prefetch and concurrency. | The same four-group input cannot complete at group prefetch five and one active group. Four active groups deliver all input values. | The effective active-group cap is unavailable. |
| K22 | Kotlin 2.3.21 with `-Werror`, kotlinx.coroutines 1.10.2 and OpenJDK 21. Both channel declarations compile. The channel owns cancellation and undelivered callbacks. | Sending the resource succeeds and no receiver takes it. Cancellation without a release handler leaves it open. Registering its close callback releases it. | The resource's state after cancellation is unavailable. |
| G22 | Go 1.27.4 and golangci-lint 2.15.0 with errcheck, govet and Staticcheck. Vet and all selected lints pass. The outcome occurs sequentially under the pinned pool implementation. | A second checkout reuses the allocation and overwrites the returned view from `first` to `other`. An independently owned copy still reads `first`. | The later checkout's effect on the caller's bytes is unavailable. |
| R21 | Rust and Clippy 1.100.1 with `-D warnings`, Tokio 1.54.1. Both policies compile. Tokio owns `Burst` and `Skip` scheduling behavior. The existing `rust-tokio-interval-restarts-before-delayed-tick` rule owns recreated intervals. This fixture retains one interval and applies a budget of one immediately due catch-up tick. | After the same paused-clock delay, `Burst` delivers five immediate ticks and `Skip` delivers one. | The observed catch-up count for the named delay is unavailable. |

## Batch 18 qualification

[Reproduction and pinned dependencies](../tools/ecosystem-rule-qualification/batch-18/README.md) · [Completion boundary evidence](ecosystem-contract-evidence.md#completion-boundary-facts)

| Candidate | Pinned standard checks and overlap | Regression and passing outcomes | Unresolved input |
| --- | --- | --- | --- |
| J23 | OpenJDK 21.0.13 with `-Xlint:all -Werror`, Spring Test 6.2.12 and JUnit Platform 1.12.2. Spring owns default test rollback and both JUnit tests pass. | The rollback test registers the callback and the required commit effect runs zero times. The committing control registers the same callback and sees it run once. | Whether the test exercised the required commit effect is unavailable. |
| K21 | Kotlin 2.3.21 with `-Werror`, kotlinx.coroutines Core and Test JVM 1.10.2. Both sharing policies compile. Coroutine state machinery owns replay expiration. | The same use of the resubscribed flow acts on generation one before refresh. Immediate expiration waits for generation two and only then acts. | Whether the replay caused the decision before refresh is unavailable. |
| G24 | Go 1.27.4 and golangci-lint 2.15.0 with errcheck, govet and Staticcheck. Vet, lints and race-enabled loopback tests pass. `ResponseController` owns the `ErrNotSupported` result. | The opaque wrapper yields the unsupported result and the client misses the first event window. `Unwrap` succeeds and the client receives the same event while the handler remains open. | The first event's delivery time in the required window is unavailable. |
| R23 | Rust and Clippy 1.100.1 with `-D warnings`, Tokio 1.54.1. Tokio enforces the channel capacity of one. Both strategies compile. | Four workers overlap after the consumer dequeues and spawns work. A separate admission bound reduces peak active workers to two at the same capacity and workload. | Observed peak active workers is unavailable. |

## Batch 19 qualification

[Reproduction and pinned dependencies](../tools/ecosystem-rule-qualification/batch-19/README.md) · [Client boundary evidence](ecosystem-contract-evidence.md#client-boundary-facts)

| Candidate | Pinned standard checks and overlap | Regression and passing outcomes | Unresolved input |
| --- | --- | --- | --- |
| J24 | OpenJDK 21.0.13 with `-Xlint:all -Werror` and Avro 1.12.1. `SchemaCompatibility` owns the schema verdict and accepts both writers with the same old reader. | Writing the same ten-second instant as microseconds makes the deployed milliseconds reader observe 10,000 seconds. The milliseconds writer preserves ten seconds. | The old reader's value interpretation is unavailable. |
| K24 | Kotlin 2.3.21 with `-Werror`, matching Compose compiler plugin, Compose Desktop 1.9.4 and kotlinx.coroutines JVM 1.10.2. Both compositions compile. Compose owns saved-state restoration. | Restoring the same draft and pending action in a new composition repeats an already completed action. Saving its consumed state preserves the draft and leaves the effect count at one. | Whether restoration caused a second execution is unavailable. |
| G23 | Go 1.27.4, gRPC 1.79.2 and golangci-lint 2.15.0 with errcheck, govet and Staticcheck. Vet, lints and race-enabled bufconn probes pass. gRPC owns when the attempt is retried. | The same operation key reaches the server twice after the first response fails with `UNAVAILABLE`. The effect counter reaches two without server deduplication and stays at one with it. | Whether the retry repeated the committed effect is unavailable. |
| R24 | Rust and Clippy 1.100.1 with `-D warnings`, reqwest 0.12.28 and Tokio 1.54.1. Both profiles compile. reqwest owns connection pooling within a client. | Four identical HTTP/1.1 loopback requests open four connections with a new client for each request and one through a shared client's handles. The declared budget is one. | The number of opened connections on the effective profile is unavailable. |

## Batch 20 qualification

[Reproduction and pinned dependencies](../tools/ecosystem-rule-qualification/batch-20/README.md) · [Deployment boundary evidence](ecosystem-contract-evidence.md#deployment-boundary-facts)

| Candidate | Pinned standard checks and overlap | Regression and passing outcomes | Unresolved input |
| --- | --- | --- | --- |
| J25 | OpenJDK 21.0.13 with `-Xlint:all -Werror`. Both profiles compile. The virtual-thread executor and downstream semaphore enforce their own contracts. | Eight virtual jobs complete in each run. Eight calls are outstanding at the same two-permit downstream gate without admission control. Bounded admission holds the measured peak to four. | Observed outstanding requests at the effective pool is unavailable. |
| K25 | Gradle 8.13 and Kotlin Multiplatform 2.3.21 with JDK 21. Both producer publications succeed. The independent JS IR consumer build owns the exact `No matching variant` diagnostic for `org.jetbrains.kotlin.platform.type=js`. | The pinned JS consumer fails resolution against the JVM-only publication and compiles against the JVM and JS publication of the same coordinates. Use the Gradle job and its variant-resolution output as the diagnostic. | The same dependency coordinates are unavailable in an empty fixture repository. Gradle reports `Could not find` without a matching-variant verdict. |
| G25 | Go 1.27.4 and golangci-lint 2.15.0 with errcheck, govet and Staticcheck. Vet, lints and race-enabled tests pass. The existing `go-http-request-decompression-unbounded` rule finds the supported inline copy. Normal CLI comparison left the separate routed JSON decoder to revision-bound evidence. | A 58-byte request fits the 1024-byte wire guard. The routed decoder accepts 8203 decoded bytes without the separate 4096-byte limit. The passing profile rejects that same request with HTTP 413. | Whether the effective decoded consumer accepts the measured payload is unavailable. |
| R25 | Rust and Clippy 1.100.1 with `-D warnings`, OpenTelemetry SDK 0.31.0. Both profiles compile. The SDK owns the exporter drain. | The same accepted span has not reached the exporter when the application reports early success. Waiting for the bounded SDK shutdown exports one span before the same report. | The number exported when completion is reported is unavailable. |

[Gradle publication qualification](https://github.com/huyz0/autoreview/actions/runs/47621370650/job/145992981926)
