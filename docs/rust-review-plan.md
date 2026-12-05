# Deterministic Rust review coverage

## Goal

Maximize useful coverage across Rust and its ecosystem. Automatically select checks using changed packages, build contexts, resolved dependencies, and API evidence. Ask repositories to declare contracts that source and build metadata cannot establish, such as latency budgets and permitted status codes. Record which scopes were analyzed and which still need evidence.

## Standard tooling boundary

This is a comparison of rule sets. The repository's build and lint pipeline runs Cargo, rustc, Clippy, and rustdoc before review. AutoReview's proposed work is source and artifact analysis. External checks and CI are references in this catalog. External evidence, when needed, comes from results or artifacts supplied by CI for the reviewed revision. AutoReview can compare existing Cargo manifests, lockfiles, and supplied resolution output. Actual feature unification and target selection require matching resolution evidence.

The current engine has Cargo and Clippy adapters. This assessment records them as existing infrastructure. The Rust coverage plan adds no standard-tool invocation, adapter rollout, or changes to existing adapter behavior.

| Standard coverage | Overlap | AutoReview scope worth implementing |
| --- | --- | --- |
| Cargo and rustc compile, resolve, and link | Borrow and lifetime violations, type and trait errors, unavailable APIs, invalid macro output, invalid manifests, and target/feature build failures | Diff-aware explanations that link a changed manifest, feature, or generated input to an affected unchanged crate. A compiler diagnostic by itself is external coverage. |
| rustc `unused_must_use` | Directly ignored must-use results and futures | Follow results through bindings, helpers, and success/error paths after the compiler considers the result used. |
| rustc `dropping_references`, `invalid_atomic_ordering`, E0793, and `unexpected_cfgs` | Direct drops of references, invalid atomic orderings, unaligned packed-field references, and unexpected cfg names or values | Guard ownership and shutdown, meaningful atomic protocols, and a base/head change in selected cfg values. Registered `rust-drop-reference` already overlaps the compiler lint. |
| Clippy `unused_io_amount`, `zombie_processes`, and `await_holding_lock` | Direct discarded I/O counts, recognized child processes without a wait, and recognized synchronous guards held across await | Model checked or bound counts that fail to protect a later consumer, child ownership crossing helpers or shutdown branches, and specific lock or channel wait cycles. |
| Clippy `uninit_vec` and `uninit_assumed_init` | Recognized direct uninitialized vector and assumed-initialized value patterns | Track the initialized prefix or fields across helper calls, aliases, or reachable paths. Existing native vector coverage has a shared region with `uninit_vec`. |
| Clippy iterator, conversion, and unsafe style lints | Mechanical redundant collection, eager cloning, lossy cast, transmute, and safety-comment patterns where the applicable lints are enabled | Retain only additional proof tied to a growing workload, a declared range or unit, an observable protocol consequence, or explicit ownership identity. |
| External ecosystem checks | Advisory databases, license policy, supported semver checks, doctests, Miri, Loom, SQLx preparation, and performance runs | Document each external owner. Consume supplied evidence for declared project contracts or attribute a change to its affected dependency, context, or API. |

Clippy overlap depends on the enabled lint set and its precise match scope. The catalog's **External** rows identify outside ownership of the stated check. **External** alongside another route reserves only the distinct extension described in the evidence column. Existing overlapping rules are inventory items. Any future rule removal would need to account for stable rule IDs and the coverage users currently rely on.

## Current AutoReview baseline

The baseline is merged revision `1099877`. The source inventory contains **29 Rust-specific YAML definitions** and **29 rule registrations in the Rust native review module**. These counts describe source inventories and can overlap by behavior. Additional Rust checks reach the CLI through shared rules, call-sequence and result-use analysis, and external adapters.

| Component | Existing scope |
| --- | --- |
| Patterns and shared flow | Selected command exit-status checks, lock-guard mistakes, temp-path lifetime, file-mode mismatch, blocking calls in async code, selected Tokio constants, and local call-sequence rules. Reuse rule IDs when a stronger proof covers the same defect. |
| Native Rust review | Scoped Tokio task and cancellation checks, tracing guards across await, selected unsafe and FFI contracts, SQLx and rusqlite, Mockall, reqwest and TLS, and test assertions. |
| Cargo and external analyzers | Cargo metadata for workspace packages and build script paths, Clippy diagnostics, and optional Rust advisory audit. This supplies a foundation for a base/head target, feature, and resolution comparison. |
| Evidence | Native fixtures, CLI integration, and representative pinned history such as the Tokio assertion benchmark. A source inventory confirms registration. Fixture results, historical precision, and deployment qualification each need their own evidence. |

[Native Rust review](../crates/core/src/analyzers/rust_review) · [Rust rule definitions](../crates/core/rules-builtin/rust) · [Cargo adapter](../crates/core/src/analyzers/cargo_review.rs) · [Clippy adapter](../crates/core/src/analyzers/clippy.rs) · [Tokio replay](../benchmarks/tokio-asserted-matches.yaml)

## Evidence routes

| Route | Use it when |
| --- | --- |
| Existing | A scoped AutoReview check already exists. Keep its rule key and verify positive and passing controls before extending it. |
| Pattern | The local syntax and recognized import are sufficient. Use established pattern families and require a nearby passing control. |
| Flow | Symbol resolution and bounded control flow can prove identity, result observation, ordering, ownership, or a reachable path. Start with the current Rust lowering. Use external type or expansion facts only with a versioned adapter and coverage reporting. |
| External | Standard Rust tooling or an ecosystem tool owns this scope. Compare its documented rules and record the relevant lint or command. Repository CI runs the tool outside the AutoReview scan. |
| Project | The comparison needs base/head manifests, feature resolution, public API, build selection, schema, configuration, or another artifact. |
| CI | A trusted job must run tests, a profiler, or a compatibility tool against the reviewed commit. Preserve the selected workload and build context. |
| Contract | The repository must declare allowed behavior or a supported interface. Bind the check to that declaration and an executable control. |

Proposed cases are candidates for implementation. The evidence in each row sets its detection boundary. Treat unresolved API identity, unsupported Rust lowering, missing macro expansion, or unavailable dependency evidence as incomplete when the context requires them. A proven empty selection is clean for that build context. Keep structural cost warnings advisory until the workload establishes impact.

## Catalog

The catalog defines **258 review checks**. A check may reuse more than one evidence route.


### Results, invariants, and control flow

| Check | Route | Evidence and passing controls |
| --- | --- | --- |
| Discarded Result or Option | Existing / Flow | Follow a resolved result through bindings, branches, and helpers. Accept propagation, observation on every live path, and an explicit best-effort contract. |
| Error silently replaced by success | Flow | Link Err from a specific call to the reachable Ok return. Accept deliberate recovery and partial results defined by the API. |
| Stale error checked | Flow | Show that a new fallible operation ran and the guard still refers to an older result. Accept intentional aggregation of earlier failures. |
| Error source erased | Contract / Flow | Verify a declared error chain through a concrete wrapper or mapping. Accept intentional redaction at public boundaries. |
| Fallible conversion truncates or wraps | External / Flow | Clippy covers configured cast patterns. Add only a proved range or unit violation tied to resolved data or the selected target. |
| Unchecked unwrap on input | External / Flow | Show a known failing input or missing variant on a reachable path. Accept a dominating guard or an explicitly panic-on-invalid contract. |
| Unreachable assertion depends on debug build | Pattern / Flow | Identify validation performed only in debug_assert on a required release path. Accept diagnostics whose effect is explicitly debug-only. |
| Eager then_some side effect | Existing / Flow | Resolve eager argument evaluation that indexes, allocates, or mutates before the guard. Accept then with a lazy closure. |
| Inclusive range indexes beyond end | Existing / Flow | Track the same collection length and index across the loop. Accept bounded exclusive ranges and proven shorter slices. |
| Zero or negative step and invalid bounds | Pattern / Flow | Resolve constant arguments to APIs that panic or cannot progress. Accept provably valid bounds or checked construction. |
| Match wildcard masks new enum state | Project / Contract | Compare resolved enum variants across revisions for a declared exhaustive mapping. Accept an intentional forward-compatible fallback. |
| Unconditional recursion or recursive drop | External / Flow | rustc unconditional_recursion covers recognized direct cases. Require new evidence for a reachable multi-method or destructor cycle. |
| Overflow before widening | External / Flow | Show arithmetic can overflow in the original type before conversion. Accept widening operands first or checked arithmetic. |
| Duration or unit mismatch | Flow / Contract | Resolve constructor and declared units or compare a known incompatible scale. Accept explicit unit conversions. |
| Wrong domain key or index swapped | Contract / Flow | Use declared argument roles or newtypes and a resolved call. Accept independently typed, approved conversions. |
| Expired or negative wall-clock interval | Existing / Flow | Extend wall-clock elapsed unwrap to checked conversion and error flow. Accept Instant for durations and explicit handling of clock adjustment. |

### Ownership, Drop, filesystem, and process

| Check | Route | Evidence and passing controls |
| --- | --- | --- |
| Drop called on a reference | External | rustc dropping_references covers the direct case. Existing rust-drop-reference overlaps it. Track ownership under the separate forgotten-guard check. |
| Forgotten ownership guard | Existing / Flow | Resolve mem::forget or ManuallyDrop for a guard with a remaining completion obligation. Accept explicit transfer and valid raw ownership protocols. |
| Read/write mode mismatch | Existing / Flow | Connect File/OpenOptions mode to the same handle and operation. Accept a separate handle or the correct flags. |
| Temporary path outlives owner | Existing / Flow | Follow TempDir/NamedTempFile paths into returned, stored, or spawned work. Accept returning the owner or persisting the file. |
| Temporary buffered writer loses flush error | Existing / Flow | Prove pending writes and a success return without observed flush or into_inner. Accept deliberate cleanup with observed errors. |
| Partial read or write loses bytes | External / Flow | Clippy unused_io_amount covers recognized discarded counts. Follow a checked or bound count that still lets a short read reach a fixed-width decoder, or a short write reach a completion claim. |
| Seek changes the wrong handle or offset | Flow | Follow a known seek and subsequent I/O through aliases. Accept separate cursors and intentional relative seeks. |
| Zero-byte I/O loop makes no progress | Flow | Track loop retry on Ok(0) for a resolved finite stream. Accept EOF termination and explicitly readiness-driven retries. |
| Unordered file replacement | Flow / Contract | Prove same destination and independently scheduled whole-file writes with distinct payloads. Accept ordering or distinct destinations. |
| Atomic replacement durability | Contract / CI | Declare platform and durability requirement, then exercise file sync, rename, and parent sync where applicable. |
| Descriptor reused after close or transfer | Flow | Track OwnedFd, IntoRawFd, FromRawFd, or C handle ownership across transfer and close. Accept borrow-only references. |
| Double ownership from raw descriptor | Flow | Prove two owning wrappers created from the same raw handle source. Accept dup or ownership transfer into a single wrapper. |
| Command output used without exit check | Existing / Flow | Tie status and stdout to the same Output. Accept success validation or declared treatment of nonzero exits. |
| Child process never reaped | External / Flow | Clippy zombie_processes covers recognized local paths. Extend only to explicit cross-boundary ownership, such as a child moved into a wrapper whose shutdown path loses the handle. |
| Child pipe blocks while parent waits | Flow | Prove a piped stream and a wait path with no effective concurrent drain. Accept wait_with_output or an owned drain. |
| Command timeout leaks child tree | Flow / Contract / CI | Resolve timeout/drop and child ownership, then test declared shutdown and descendant handling. Accept an explicit kill-and-reap path. |
| Path join discards intended base | Flow | Resolve an absolute component or rooted Windows path that replaces the base. Accept a validated relative component. |
| Directory traversal and private file modes | Existing / Flow / Contract | Resolve trusted containment and declared private paths. Accept symlink-aware containment and approved file modes. |

### Tokio, async Rust, and concurrency

| Check | Route | Evidence and passing controls |
| --- | --- | --- |
| Spawned result is detached | Existing / Flow | Resolve Tokio spawn and handle ownership through discard or drop. Accept intentional supervision, joining, or declared background ownership. |
| Timeout consumes task ownership | Existing / Flow | Follow owned JoinHandle into a timeout and model its return edge. Accept a borrowed handle with an abort-and-join path. |
| Aborted task never joined | Flow | Link abort to the same task and a shutdown contract requiring observed termination. Accept a later await or supervisor drain. |
| JoinError discarded | Existing / Flow | Distinguish outer JoinError from inner application error. Accept observing both layers when both are part of success. |
| JoinSet drops live children | Flow / Contract | Track owned JoinSet and exits that should drain work. Accept explicit abort/drain or a deliberate fail-fast contract. |
| TaskTracker wait cannot finish | Flow | Prove the same tracker is awaited without closing and with no owner able to close it. Accept close plus observed worker completion. |
| Cancellation token bound to wrong tree | Flow | Resolve parent/child token identity and ignored cancellation. Accept a deliberately independent scope. |
| Cancellation race loses partially completed I/O | Existing / Flow | Track a fresh read_exact or write_all future recreated in select branches. Accept retained pinned futures or cancellation-safe operations. |
| Disabled select branch still constructs eager work | Flow | Resolve branch expressions evaluated before a false guard and prove a side effect on construction. Accept deferred work inside the future body. |
| Biased select starves shutdown | Flow / CI | Require biased selection and a branch proved continuously ready ahead of shutdown. Use controlled runtime tests for load-dependent readiness. |
| Select retries on closed receive | Flow | Follow terminal None or Closed to a back edge with no disabling state. Accept break, branch disabling, or an intentional protocol. |
| Broadcast lag discarded | Flow / Contract | Resolve Lagged separately from Closed and apply the declared replay/loss policy. Accept deliberate drop with accounting. |
| Watch receiver processes stale version | Flow | Trace changed and borrow/borrow_and_update on the same receiver. Require a repeated observation or missed-update witness. |
| Oneshot sender or receiver dropped | Flow | Prove the only delivery owner exits before required completion. Accept intentional cancellation and explicit closed handling. |
| Channel reserve permits held across blocking work | Flow / Contract | Prove held permits and the same capacity needed by the wait. Accept dropping the permit or independent resources. |
| Unbounded channel used on bounded subsystem | Contract / CI | Declare memory or queue policy and verify queue depth under a representative load. An unbounded constructor is an advisory signal. |
| Zero capacity or interval | Existing / Flow | Resolve the actual Tokio API and constant value. Accept other channel implementations with zero-capacity rendezvous. |
| Interval missed-tick policy mismatched | Contract / Flow | Compare effective Burst/Delay/Skip and initial tick handling to a declared scheduling contract. Accept explicitly configured behavior. |
| Runtime nested blocking | Existing / Flow | Resolve the active runtime type, spawn site, and block_on/block_in_place call. Accept a blocking worker or supported runtime boundary. |
| Blocking I/O or CPU work on an async executor | Existing / Flow / CI | Resolve blocking std, reqwest, or library APIs and lexical execution scope. Use a workload for CPU-bound claims. |
| spawn_blocking shutdown assumes abort works | Flow / CI | Track started blocking tasks and declared shutdown guarantees. Verify cooperative cancellation in an integration test. |
| Synchronous mutex guard across await | External / Flow | Clippy await_holding_lock covers recognized guards. Add only distinct evidence such as a proved dependency cycle or a resolved custom guard missed by the enabled lint. |
| Tracing entered guard crosses await | Existing / Flow | Follow the same entered span capable of remaining active across suspension. Accept Instrument or a synchronous scope. |
| Two locks acquired in reverse order | Flow / CI | Report a cycle only with matching lock identity and reachable paths. Verify schedule-sensitive candidates with Loom. |
| Task waits for a worker needing its held lock | Flow | Prove the same mutex blocks the only worker that can complete the wait. Accept unlock-before-await or independent locks. |
| Semaphore acquisition can never succeed | Flow / Contract | Compare fixed requested permits with actual capacity and model additions. Accept capacity growth or a smaller request. |
| Atomic load/store ordering invalid for operation | External | rustc invalid_atomic_ordering covers invalid known combinations. Memory-model intent has its own contract and Loom evidence row. |
| Acquire/release protocol or missed wakeup | Contract / CI | Declare publication or notification semantics and use Loom to exercise the supported interleavings. |
| Work launched without a concurrency bound | Flow / Contract / CI | Detect fan-out from a growing source and absence of a proved limit. Require a budget and workload for gating. |
| Retry loop ignores delay, cancellation, or cap | Flow / Contract | Track the back edge and effective backoff, attempt budget, and deadline. Accept bounded retries or a delegated provider policy. |
| Cancellation between two required effects | Contract / Flow / CI | Declare the atomic or recoverable operation and identify suspension between its effects. Exercise abort and recovery in CI. |

### Unsafe, FFI, layout, and platform

| Check | Route | Evidence and passing controls |
| --- | --- | --- |
| Vec length exceeds initialization | Existing / External / Flow | Clippy uninit_vec covers its direct pattern. Keep existing scoped proof and prioritize initialized-prefix evidence across aliases, helper calls, and branches. |
| MaybeUninit assumed initialized too early | External / Flow | Clippy uninit_assumed_init covers recognized direct uninitialized constructions. Target a bound value or aggregate whose necessary write is bypassed on a reachable path outside that scope. |
| slice::from_raw_parts invalid empty pointer | Pattern / Flow | Resolve null even when length is zero. Accept a valid nonnull aligned empty sentinel. |
| Incorrect units or overflow in raw slice length | Flow | Track element count, size_of multiplication, and signed or isize conversion. Accept a bound or checked arithmetic. |
| Reference created from unaligned packed field | External | rustc E0793 rejects a reference to an unaligned packed field. Raw pointer lifetimes and unsafe access contracts have separate rows. |
| Allocator or Layout mismatch | Flow | Follow allocator identity and layout from allocation to deallocation. Accept a matching allocator and layout. |
| Overlapping copy uses nonoverlapping routine | Flow / CI | Prove two ranges share an allocation and overlap. Verify unresolved cases with Miri under known input. |
| Aliased mutation with live shared reference | Flow / CI | Require explicit borrow and range evidence for a local case. Use Miri for supported runtime paths. |
| CString pointer outlives owner | External / Flow | Follow the pointer from temporary or scoped CString into retained FFI storage. Accept owner lifetime or explicit transfer. |
| Raw FFI ownership reclaimed twice | Flow | Resolve into_raw/from_raw identities and ensure one reclamation. Accept transferred ownership and matching library free. |
| C string lacks termination or length proof | Flow / Contract | Require proof of allocation range and the documented NUL or length contract before borrowing the output. |
| Panic crosses FFI boundary or Drop | Existing / Flow | Extend known unconditional panic cases to resolved error paths and declared ABI. Accept explicit boundary handling and ordinary fallible APIs. |
| Unsafe impl of Send or Sync misses invariant | Contract / CI | Require declared thread ownership and synchronization invariant, plus targeted Loom or Miri evidence as applicable. |
| Invalid enum discriminants or transmute layout | External / Flow | Resolve ABI layout, destination validity, and source value for concrete cases. Accept checked conversion. |
| Unsafe documentation and lint policy | External | rustc unsafe_op_in_unsafe_fn and configured Clippy safety documentation or block lints belong in repository CI. |
| FFI header or ABI drift | Project / CI | Compare generated headers and exported ABI under the shipped target. Accept intentional versioned API changes. |
| Platform integer or errno mismatch | External / Project / CI | Compare pointer widths, signedness, and platform-specific binding types. Exercise supported targets. |
| Pinning or self-reference invariant | Contract / CI | Track a local move after pinning where ownership is proved. Use a dedicated fixture and Miri for declared layouts. |

### HTTP, web frameworks, and RPC

| Check | Route | Evidence and passing controls |
| --- | --- | --- |
| reqwest client rebuilt inside loop | Existing / Flow | Resolve a fresh client per iteration and prove reuse is allowed. Accept intentionally isolated clients. |
| HTTP status discarded before success decode | Flow / Contract | Tie rejected status and success-only JSON or bytes consumer to the same Response. Accept error_for_status or declared error-body decoding. |
| Large or compressed HTTP body read without limit | Flow / Contract / CI | Resolve body audience and effective limits at application and transport layers. Verify decoded-size budgets on representative input. |
| HTTP body consumed before forwarding or retry | Flow | Track same body or streaming source after consumption. Accept replayable bytes, rebuilt requests, and deliberate ownership transfer. |
| Request dropped deadline or cancellation | Flow / Contract | Follow the same request context through their supported client APIs. Accept a declared independent cleanup budget. |
| HTTP retry of a non-idempotent operation | Flow / Contract | Resolve the method, effective retry policy, and idempotency contract. Accept declared replay keys and reproducible bodies. |
| Credential visibility and plaintext transport | Existing / Flow | Extend recognized reqwest header construction and request scheme checks. Accept sensitive headers and approved local exceptions. |
| TLS verification overridden | Existing / Project / Contract | Resolve TLS builder options and ignored checks, and compare deployed policy. Accept a trusted private CA with normal verification. |
| Redirect or outbound destination bypasses policy | Flow / Contract | Track actual request sources, destination use, and declared validator identity. Accept recognized destination validation. |
| Axum route or method coverage changes | Project / CI | Compare resolved router registrations and test positive and negative route/method cases on the supported Axum version. |
| Axum middleware missing from routes | Project / Contract / CI | Resolve Router composition and layer ordering for a declared authentication or rate-limit matrix. |
| Axum extractor order or state mismatch | External | Use the compiler for Handler trait bounds, extractor ordering errors, and state type compatibility. Keep router registration, middleware order and endpoint contract changes in their own rows. |
| Actix middleware or app data binding changes | Project / Contract / CI | Resolve app/scope registrations and declared state or middleware rules. Verify representative requests. |
| Tower layer order breaks timeout or backpressure | Flow / Contract / CI | Resolve layer order and service identity. Check behavioral acceptance for concurrency limits, readiness, and timeouts. |
| Tower ignores poll_ready before call | Flow | Track the same Service instance and applicable readiness contract. Accept ServiceExt::oneshot or proved readiness. |
| Tonic request loses deadline or metadata | Flow / Contract / CI | Resolve interceptor and request metadata assignment with declared propagation rules. Test cancellation and status mapping. |
| Tonic stream fails to observe terminal error | Flow | Track Stream item Result and completion path. Accept intentional partial results and propagated terminal status. |
| Protobuf compatibility or generated client drift | Project / CI | Compare schema IDs and generated code under pinned tools. Exercise old-reader and new-reader combinations. |
| OpenAPI contract and server implementation diverge | Project / CI | Compare declarations, generated endpoints, and contract tests for supported methods and fields. |

### Serialization, parsing, and protocol contracts

| Check | Route | Evidence and passing controls |
| --- | --- | --- |
| Serde renamed or removed public field | Project / Contract / CI | Read effective serde attributes on shipped types and test compatibility with recorded payloads. |
| Serde defaults hide missing required input | Contract / Flow / CI | Declare required input fields and check the resolved deserialize path. Accept explicitly optional defaults. |
| Flattened fields or aliases collide | Flow / Project | Resolve serde attributes and actual supported expansion. Accept distinct resulting field names and intentional aliases. |
| Untagged enum shadows a later variant | Flow / CI | Require a concrete payload that matches both variants in order. Accept tagged forms or disjoint witness sets. |
| Untrusted deserialization loses depth / size bound | Flow / Contract / CI | Resolve decoder settings and effective upstream limitations. Test named size and recursion boundaries. |
| Bytes versus Unicode scalar or grapheme count | External / Contract / Flow | Prove a mismatched slicing or count operation under a declared text contract. Accept byte-oriented formats. |
| Dead or partial parser branch | External / Flow / CI | Use known parser combinator identities, branch order, and a distinguishing payload. Accept intentional prefix reads or explicit complete parsing. |
| Unchecked checksum or signature interpretation | Existing / Flow / Contract | Require a declared integrity contract and prove the verification result is consumed before trust. Accept a supported verified wrapper. |
| Base64 alphabet or padding mismatch | Flow / Contract | Compare resolved encoder/decoder settings to the versioned wire format. Accept a negotiated variant. |
| Lossy integer or float representation in wire output | Flow / Contract / CI | Declare acceptable range and precision. Check resolved conversions and round-trip boundary fixtures. |

### Data access, messaging, and caches

| Check | Route | Evidence and passing controls |
| --- | --- | --- |
| Interpolated SQL passed to raw execution | Existing / Flow | Resolve SQLx, Diesel, tokio-postgres, and rusqlite sinks independently. Accept bound values and declared allowlisted SQL identifiers. |
| SQLx transaction operation escapes to pool | Existing / Flow | Prove a write uses the parent pool while its local transaction remains live. Accept the transaction executor or unrelated pool. |
| Transaction result or completion error dropped | Flow | Trace BEGIN, operation results, commit, and rollback on the same transaction. Accept observed completion or transferred ownership. |
| Row stream errors or partial results lost | Flow / Contract | Follow TryStream termination and collected item errors. Accept explicit partial-result semantics. |
| Required updated row count ignored | Contract / Flow / CI | Declare expected cardinality and check rows_affected on the same update. Test stale or missing records. |
| Queries issued per input item | Existing / Flow / CI | Identify resolved per-item query calls in a growing loop. Accept proved bounded work or verify batching benefits by measuring query count. |
| Database pool created per operation | Flow | Resolve pool construction and scope. Accept deliberate isolation or a shared injected pool. |
| Unbounded result collection from database | Flow / Contract | Require a declared maximum, recognized query or stream limit, and the result consumer. Accept bounded pages. |
| Diesel query outside declared transaction scope | Flow / Contract | Identify the actual transaction closure and receiver. Accept a deliberate independent connection. |
| Migration is incompatible with deployed versions | Project / CI | Use declared migration engine and rolling-version policy. Verify expand/contract and old application queries. |
| Migration transaction mode conflicts with SQL | Project / Contract | Resolve dialect and migrator wrapping. Accept an explicit nontransactional mode for operations that require it. |
| SQLx macro metadata stale | External / Project / CI | Verify locked SQLx features and offline query metadata against declared schema. Accept equivalent regenerated metadata. |
| Message ack precedes durable processing | Flow / Contract / CI | Resolve broker, delivery and ack mode. Pass success-only ack and verify redelivery on failure. |
| Delivery result errors ignored on publish | Flow / Contract | Distinguish local send from broker confirmation. Accept policy-approved best effort and observed provider confirmation. |
| Outbox or checkpoint occurs out of order | Contract / Flow / CI | Declare the transaction and publication pair or offset protocol. Exercise a crash between the required effects. |
| Redis pipeline results lose per-command error | Flow / Contract | Pin client version and actual return contract for query/pipeline operations. Accept explicit aggregate and per-command handling where required. |
| Cache key omits tenant or variant | Contract / Flow / CI | Declare key dimensions and trace the key to cache and backing operation. Test same IDs under distinct tenants or variants. |
| Cache capacity or eviction misconfigured | Existing / Contract / CI | Resolve Moka or another cache's effective capacity and expiry settings. Test declared capacity and eviction behavior. |
| Cache invalidation misses affected key | Contract / Flow / CI | Tie the write to the cache key family and verify read-after-write behavior across supported replicas. |

### Cargo, workspaces, features, and supply chain

| Check | Route | Evidence and passing controls |
| --- | --- | --- |
| Dependent package affected by manifest-only change | Project | Compare source artifacts or supplied base/head resolution snapshots. Attribute a changed feature, dependency or target to unchanged consumers. The repository build owns any compiler failure. |
| Workspace membership changes | Project | Compare Cargo's effective members, exclusions, default members, and nested workspaces. Accept deliberate removals recorded in policy. |
| Local path dependency moves or disappears | Project | Resolve directories in both snapshots and track unchanged importers. Accept valid replacement paths and intentional removal. |
| Feature activation changes through unification | Project | Compare resolved node features for a named target and invocation. Verify consumers when optional features begin or cease to unify. |
| Resolver or edition changes feature behavior | Project / CI | Compare actual graph and compiler outcomes for dev, build, target, and normal dependencies under selected resolvers. |
| Default-features disabled upstream but re-enabled elsewhere | Project / Contract | Explain which edge activates the default feature and compare a declared minimal feature set. |
| Mutually exclusive feature combination ships | Project / CI | Declare supported combinations and exercise them. Accept intentional compile_error gates for unsupported combinations. |
| Broken no-default-features or no_std build | External / CI | Run the declared no-default-features and no_std build matrix in repository CI. Source review can explain changed feature edges in a separate project check. |
| New public item gated behind unexpected cfg | Project / CI | Compare visibility under equivalent features and targets. Accept an intentional feature boundary. |
| Invalid cfg spelling or unregistered custom cfg | External | Use rustc check-cfg and repository build-script registration of expected cfg values. Compare effective target or feature changes in a separate project check. |
| Declared MSRV regresses | Project / CI | Run the minimum declared compiler against the supported feature matrix and locked dependency solution. |
| Package compiles as workspace member only | Project / CI | Check the packaged crate using published manifest semantics and declared default features. |
| Package contents omit files | Project / CI | Compare cargo package file listings and verify generated code, embedded files, licenses, and readmes. |
| Lockfile resolution drift | Project / CI | Compare package identity, source, version and checksums in the resolved graph. Check locked commands on a clean checkout. |
| Dependency source changes or mutable Git refs | Project / Contract | Compare effective registry, patch, replace, and Git revision against declared source policy. |
| Duplicate major versions or forbidden licenses | External / Project / Contract | Pin cargo-deny or equivalent and compare the relevant resolved dependency graph with repository policy. |
| Introduced advisory exposure | Existing / External / Project | Pin cargo-audit and advisory-data revision. Report newly affected package paths under the selected lockfile. |
| Dependency release-age policy | Project / Contract | Use verified release dates and explicit allowlists. Treat missing dates as incomplete evidence. |
| Build script rerun inputs incomplete | Project / Flow / CI | Resolve tracked file and environment dependencies behind rerun-if declarations. Change an input in a two-build fixture. |
| Build script writes source or depends on external state | Project / Contract / CI | Resolve actual script, declared inputs, and output directories. Verify reproducibility in a trusted build. |
| Generated code and source schema drift | Project / CI | Pin bindgen, prost, tonic or code generators and compare generated output after a clean run. |
| Proc macro expansion changes downstream behavior | Project / External / CI | Use expansion/toolchain evidence or downstream compile fixtures for changes in generated items. |
| Target-specific linking or native feature mismatch | Project / CI | Check declared target triples, native libraries, linker config and target-dependent features with real builds. |
| Public API breaking change | External / CI | Use an external pinned semver checker against equivalent targets and feature sets. Review-specific old/new consumer evidence has a separate API contract row. |
| Auto-trait, generic bound, or error-type API break | Project / CI | Build external consumer fixtures for Send/Sync, trait bounds, inference, public error types, and opaque return types. |
| Rustdoc and examples diverge from shipped APIs | External | The repository runs doctests, builds examples, and selects rustdoc lints under the feature sets it publishes. |

### Performance, allocator use, and instrumentation

| Check | Route | Evidence and passing controls |
| --- | --- | --- |
| Collect before first result or search | Existing / External | Keep the existing coverage inventory and check for overlap with Clippy needless_collect or a direct iterator simplification. Add only a distinct proven consequence. |
| Accidental clone before filter or take | External / Flow | Clippy iter_overeager_cloned covers familiar iterator shapes. Add only type-resolved ownership evidence beyond those shapes. |
| Clone through Arc, Rc, or Cow changes cost | External / Flow / CI | Distinguish handle clones from deep allocation and measure relevant workloads. |
| Quadratic membership check or front removal | Flow / CI | Prove collection grows with input and operations traverse or shift it. Pass fixed small collections unless measured. |
| Repeated regex compilation or serialization in loop | Pattern / Flow | Resolve actual constructor and loop invariants. Accept input-specific construction and intentional reconfiguration. |
| Repeated string reallocation | External / Flow / CI | Identify proved repeated rebuilding or string concatenation of growing content. Verify allocation reduction. |
| Large backing buffer retained by small view | Flow / CI | Track shared backing allocation and longer-lived owner. Verify retained memory with a representative case. |
| Read whole file or stream without a size budget | Flow / Contract / CI | Resolve file/source size limits and buffering behavior under a declared workload. |
| Repeated heap pinning or dynamic dispatch in hot loop | Flow / CI | Use known hot-path evidence and measure cost under equivalent behavior. Record branch and workload conditions. |
| Tasks created for trivially small in-loop work | Flow / CI | Advisory for resolved fan-out on invariant, tiny work. Verify scheduler overhead and throughput. |
| Lock contention or pool saturation regression | CI | Compare representative workloads and variance with explicit latency, queue or contention budgets. |
| Binary size, build time or macro expansion growth | CI / Contract | Measure named targets, profiles, and toolchain with fixed inputs and explicit budgets. |
| Allocation or throughput budget exceeded | CI / Contract | Compare fixed workloads using a pinned benchmark tool and sample policy. Keep absolute and relative limits explicit. |
| Tracing span dropped or wrong parent | Existing / Flow | Resolve spans and propagation through owned futures. Allow intentional roots and detached background work. |
| Metric units, labels or cardinality regress | Project / Flow / Contract | Verify declared units, counter semantics and label dimensions against resolved instrument registrations. |
| High-cardinality field or secret in telemetry | Flow / Contract | Resolve redaction and label policy. Review the field identity without including the sensitive value in findings. |

### Test behavior, tooling, and release validation

| Check | Route | Evidence and passing controls |
| --- | --- | --- |
| Discarded matches or tautological assertion | Existing / Flow | Resolve executed tests and assertion inputs. Accept an actual failure path and intentional panic assertions. |
| Background assertion failure ignored | Existing / Flow | Identify assertions reachable through a spawned worker and require relevant join failure observation. |
| Shared process state breaks parallel tests | Existing / Flow / CI | Trace current directory, environment, fixed ports, or shared mutable state. Accept isolated processes and scoped synchronization. |
| Deterministic async timer tests | Contract / CI | Use selected Tokio test-time controls for a declared timer contract. Check that conditional tests actually run. |
| Clock sleep stands in for readiness | Pattern / Flow / CI | Tie sleep to launched work without an observed readiness event. Verify readiness under adversarial scheduling. |
| Mockall fallback or context lifetime | Existing / Flow | Extend actual expectation ordering and static context retention to recognized builder paths. |
| Missing negative cases for required boundaries | Contract / CI | Declare the required observable failures and verify that named cases are present and pass for the reviewed commit. |
| Snapshot asserted without content sensitivity | External / CI | Use the snapshot tool in CI and require a deliberate output change that makes the named verification fail. |
| Property tests never execute or hide failure | Flow / CI | Verify the resolved runner and propagated result. Report omitted properties as incomplete under the declared test setup. |
| Fuzz regression behavior | CI | Run checked-in seeded cases or a pinned fuzz budget against changed parsing and protocol targets. |
| Miri-defined behavior smoke matrix | CI / Contract | Run named unsafe or FFI-adjacent tests on supported configurations and record skipped paths explicitly. |
| Loom schedule coverage | CI / Contract | Exercise declared concurrency invariants within a pinned schedule bound. Record the explored scope. |
| Nextest or cargo test selection drift | Project / CI | Compare discovered tests and selected test profiles. Detect tests filtered out, ignored, skipped, or never started. |
| Flaky test retry masks deterministic failure | Project / CI | Record retries and repeat runs on the exact commit. Gate only against a declared policy and workload. |
| Coverage and changed-path evidence | CI / Contract | Compare equivalent targets, feature sets and test lists with named coverage thresholds. |
| CLI failure hidden behind successful exit | Flow / CI | Trace return and process status through clap, anyhow, or custom main. Exercise a real failure path and stderr contract. |

### Ecosystem and application boundaries

| Check | Route | Evidence and passing controls |
| --- | --- | --- |
| Tracing subscriber installed twice | Flow | Resolve resolved global initialization on a repeatable path. Accept try_init, shared guards, or one owner. |
| Configuration source priority changes | Project / Contract / CI | Compare layered file, env and CLI precedence with a declared example. Test conflicts and absent values. |
| Feature flag value interpreted inconsistently | Flow / Contract | Trace one flag through parsing and branching under a named contract. Accept intentionally target-specific behavior. |
| Bevy system ordering or exclusive resource mismatch | Project / CI | Resolve declared schedules, resources and ordering on the pinned Bevy version. Exercise state transitions. |
| Tauri command or app capability drift | Project / Contract / CI | Compare exposed commands, configured permissions and runtime verification for a declared audience. |
| Wasm target feature or host import mismatch | Project / CI | Compare produced interfaces and features for shipped target/host combinations. Check package runtimes. |
| Embedded interrupt or register ownership contract | Contract / CI | Use declared hardware invariants and test appropriate simulator or target conditions. |
| Futures Stream consumer ignores readiness or terminal state | Flow | Resolve poll contract, pending waker registration, and post-Ready polling for the same state machine. |
| Rayon closure hides worker failure or side effect | Flow / Contract / CI | Identify actual parallel iterator and external operation. Verify deterministic effects and error behavior. |
| RustCrypto primitive or key policy mismatch | Existing / Flow / Contract | Resolve exact crate/trait bindings and declared approved modes. Accept supported compatibility exceptions. |
| Authentication or authorization flow misses declared guard | Flow / Project / Contract / CI | Check resolved route and middleware plus policy and allowed/denied role tests. |
| Redaction wrapper bypassed during error rendering | Flow / Contract | Track sensitive values into recognized Display or Debug paths. Accept validated redaction and controlled local-only outputs. |
| Archive extraction escapes destination policy | Flow / Contract / CI | Prove extracted names and symlink behavior reach filesystem writes without the declared boundary. Exercise safe and rejected entries. |
| Repository layer or SDK import policy | Project / Contract | Compare workspace and module edges for public/internal boundaries. Accept configured test and adapter exceptions. |

### Performance optimization practices

| Check | Route | Evidence and passing controls |
| --- | --- | --- |
| Repeated sort to obtain one extremum | Flow | A local vector is reordered repeatedly and the only observable result is its minimum or maximum. Pass a retained sorted order or a comparator with required effects. |
| Lookup index rebuilt inside a stable loop | Flow | The same immutable collection is converted to a map or set on each iteration. Pass modified input or one index outside the loop. |
| Full buffer copied for each small chunk | Flow | A resolved full-buffer copy feeds only one bounded range per iteration. Pass a borrowed range or an owned buffer that escapes. |
| Deep clone on a cache hit | Flow | A resolved cache hit clones a known heap-backed value for a borrow-only consumer. Pass a shared handle or a result that requires independent ownership. |
| Capacity reset defeats scratch-buffer reuse | Flow | A buffer is replaced with a fresh allocation each iteration although its ownership and lifetime remain within the loop. Pass reuse with clear, or a required memory-release policy. |
| Cross-call cache lookup followed by unconditional recompute | Flow | A known cache hit reaches the same expensive computation as a miss and the cached value is otherwise sufficient. Pass a deliberate revalidation path. |
| Whole-map scan for repeated point lookups | Flow | A growing map is iterated solely for equality on its own key while a compatible keyed lookup exists. Pass value-based searches or custom key equivalence. |
| Timed benchmark includes per-iteration setup | Flow / Contract | Identify fixture construction or cleanup inside a recognized timed loop and a contract that isolates the operation. Pass setup outside measurement or an end-to-end benchmark. |
| Benchmark input collapses to a constant | Flow / CI | Prove the measured operation is pure on fixed input, then use optimized output or a supplied benchmark comparison to establish removal. Pass input or result observation that preserves work. |
| Sparse ID range converted to dense storage | Flow / Contract | Trace external or sparse numeric IDs to a vector sized by the maximum ID. Pass a checked bound, a compact remap, or storage keyed by actual IDs. |
| Independent requests accidentally serialized | Flow / Contract / CI | Show awaited operations have distinct inputs and no dependence on preceding results under a declared concurrency policy. Pass intentional sequencing, rate limiting, or bounded concurrency. |
| Long-lived pin of a pooled buffer blocks reuse | Flow / CI | Track a borrowed or reference-counted buffer past a named completion point and tie it to a specific pool. Pass timely release or owned data retained by contract. |
| Fresh formatting allocation in a reused writer path | Flow | Identify a formatted owned string whose only consumer is a writer that can accept the same format arguments. Pass strings requiring later ownership or differing error semantics. |
| Repeated scatter/gather flattening | Flow / CI | Resolve a concat or full copy immediately before a writer with a supported vectored path, preserving byte order and short-write handling. Pass contiguous-buffer requirements or measured trivial inputs. |
| Fine-grained blocking pool handoff per chunk | Flow / CI | Resolve blocking-pool task creation in a growing I/O loop and measure it against an equivalent batched path. Pass isolated blocking operations that need separate backpressure. |

### I/O reliability and protocol handling

| Check | Route | Evidence and passing controls |
| --- | --- | --- |
| Buffered reader bypassed by raw reads | Flow | Prove a BufReader can prefetch and the same underlying stream is then read directly. Pass a single reader or a handoff preserving buffered bytes. |
| Buffered reader dropped across protocol phases | Flow | Resolve read-ahead followed by into_inner or wrapper replacement on the same stream. Pass explicit preservation of unread buffered data. |
| BufRead consumer advances by the wrong count | Flow | Tie fill_buf, bytes processed, and consume to the same reader and prove the count differs. Pass the actual processed length. |
| Buffered writes reordered through raw access | Flow | Prove pending writes and an intervening direct write to the same inner sink through get_mut or an alias. Pass a checked flush before raw access. |
| Truncation occurs before input validation | Flow / Contract | Link File::create or truncate to the destination and show a later validation failure leaves it modified. Pass validation before opening or staging plus commit. |
| Compression encoder released before finalization | Flow | Resolve a writer such as a flate2 encoder with an outstanding format footer. Pass observed finish or transfer to the owner that finalizes it. |
| Async writer shutdown error discarded | Flow / Contract | Tie shutdown to the same stream and show success escapes despite a close error the protocol requires observing. Pass propagated errors or deliberate abort semantics. |
| Half-close required before reading a response | Flow / Contract | Resolve a protocol that waits for request EOF and a receive before shutting down the write half. Pass explicit framing or write-half shutdown. |
| Framed read assumes one chunk equals one message | Flow / Contract | Resolve a stream read and a decoder that accepts one transport chunk as a complete message. Pass length or delimiter framing and a split-message fixture. |
| Decoder stalls on a full input buffer | Flow | Find a reachable repeated poll with a full buffer, no consumption, and no resize or termination. Pass an explicit frame-size rejection or demonstrated progress. |
| End-of-stream silently drops a partial frame | Flow / Contract | Prove buffered incomplete data can reach EOF and be mapped to clean completion. Pass an explicit truncation error or a protocol that permits a partial tail. |
| Retry duplicates a partially completed write | Flow / Contract | Track a short write or partial progress before a retry starts again at offset zero. Pass resuming at the observed offset or a replay-safe peer contract. |
| Seek or offset arithmetic wraps before I/O | Flow | Resolve signed or unsigned offset calculations and a proved boundary crossing in the original width. Pass checked arithmetic and a validated conversion. |
| File cursor shared through cloned handles | Flow / Contract | Resolve File::try_clone and separate seek/read sequences that depend on independent offsets. Pass positional I/O or synchronization around the full sequence. |
| Append mode defeats a positional update | Flow / Contract | Track the opened mode and a write that expects a preceding seek to select an overwrite location on the supported platform. Pass explicit overwrite mode or append-only intent. |
| File copy assumes metadata preservation | Contract / CI | Declare which ownership, timestamps, modes, or extended attributes must survive. Check supplied platform tests for the actual copy API and filesystem. |
| Child waits for stdin EOF while parent waits | Flow | Resolve piped stdin, ownership of the extracted writer, and a wait reachable while that writer remains open. Pass dropping the writer or a protocol with an explicit terminator. |
| Connect timeout leaves protocol reads unbounded | Flow / Contract | Distinguish connect-only timeout from request or per-read deadlines and trace the identified connection. Pass a deadline that applies to the subsequent phase. |
| Directory iteration ignores entries that failed to read | Flow / Contract | Resolve read_dir iteration through flatten or filter_map(Result::ok) when successful output claims a complete scan. Pass explicit accounting or contract-approved best effort. |
| Consumer treats WouldBlock or Interrupted as EOF | Flow | Match specific error kinds from the same I/O call and follow them to a successful terminal result. Pass retry/readiness handling or a propagated error. |

### I/O and data security

| Check | Route | Evidence and passing controls |
| --- | --- | --- |
| File permission is tightened after a sensitive write | Flow / Contract | Trace a declared sensitive payload to its initial open mode, then locate late chmod. Pass restrictive creation or a verified private containing directory. |
| Private creation mode leaves an existing file permissive | Flow / Contract | Resolve OpenOptions mode with a path that can already exist and apply the repository's private-file policy. Pass exclusive creation or verified permissions on the opened file. |
| Temporary file name checked before a separate create | Flow | Show the same shared-directory path is first checked and later opened without exclusive creation. Pass tempfile ownership or an atomic create_new. |
| Metadata checked on one object and used on another | Flow / Contract | Trace validation and use across separate path resolutions under a declared untrusted-directory model. Pass checking the opened object with the required platform controls. |
| Recursive deletion reaches an unconstrained destination | Flow / Contract | Resolve remove_dir_all and trace a project-declared source to its destination. Pass a verified owned temporary directory or a recognized containment boundary. |
| Sensitive file contents enter panic diagnostics | Flow / Contract | Connect a declared sensitive buffer to an interpolated panic or expectation message. Pass an opaque error category or redacted representation. |
| Secret passed as a subprocess argument | Flow / Contract | Trace a recognized credential source into Command::arg or args where process visibility violates repository policy. Pass an approved private input channel. |
| Child process inherits prohibited environment values | Flow / Contract | Resolve the command inheritance boundary and declared environment allowlist. Pass an explicitly constructed environment or an approved exception. |
| Command lookup uses an untrusted search path | Flow / Contract | Prove an influenced PATH or current directory participates in a bare executable lookup on the supported platform. Pass an approved absolute executable path and environment. |
| File mapped before validating its format bounds | Flow / Contract | Link declared untrusted mapped bytes to unchecked offset/length interpretation. Pass checked ranges and a validated format before access. |
| Decompression limit applies only to compressed input | Flow / Contract | Identify the limit's position relative to the decoder and the same decoded consumer. Pass an enforced expanded-byte limit. |
| Archive budget resets for every entry | Flow / Contract | Resolve an archive loop with a declared aggregate extraction budget and a counter reset per entry. Pass aggregate tracking as well as per-entry control. |
| Certificate and hostname refer to different peers | Flow / Contract | Compare the verified identity and actual connection destination against the service contract. Pass a declared proxy or alternate identity model. |
| Credential-bearing HTTP request crosses a redirect boundary | Flow / Contract / CI | Resolve custom redirect logic that explicitly preserves sensitive headers across origins and test declared origin rules. Pass same-origin retention or stripping. |
| TLS certificate parse loads only the first required chain entry | Flow / Contract | Trace a configured chain file to a first-item selector and a consumer that expects the whole chain. Pass full collection or a leaf-only contract. |
| Untrusted proxy headers accepted as client identity | Flow / Contract / CI | Resolve request headers used for client identity and verify a declared trusted-proxy boundary. Pass direct peer identity or verified forwarding. |
| Serving a private file bypasses response cache policy | Flow / Contract / CI | Tie a declared authenticated route and sensitive response to its effective cache headers. Pass the repository's private-cache policy or an isolated public resource. |
| Security decision uses inconsistent path normalization | Flow / Contract | Compare the representation checked against the same path after decoding or normalization before use. Pass one canonical representation with platform-appropriate containment. |
| Credential comparison bypasses constant-time API | Flow / Contract | Trace declared authentication secrets to direct comparisons on a reachable verification path. Pass the repository's approved constant-time verifier. |
| Authenticity error downgraded to an unsigned fallback | Flow / Contract | Follow a resolved signature or MAC verification failure to a successful trusted result. Pass fail-closed handling or a separately authorized unsigned mode. |

## Additional Rust checks implemented

The first seventeen batches implement source-proven cases for forty-three of the 55 performance, I/O reliability, and I/O security candidates above. The native scanner selects them automatically when the reviewed change affects a supported Rust source pattern or its dependency evidence. The remaining 12 candidates are open. The evidence route in each row above identifies the next prerequisite. Each row states the implemented detection boundary.

| Candidate | Built-in rule | Automatic trigger | Passing control |
| --- | --- | --- | --- |
| Full buffer copied for each small chunk | `rust-loop-copies-byte-buffer-for-index` | A loop body uses the standard `ToOwned::to_owned` to copy a byte slice from the standard `str` or `String` API. The only use of the copy is a simple single-byte index bound by value. | Index the borrowed bytes, move the operation outside the loop, or keep the owned value for mutation or transfer. |
| Buffered reader bypassed by raw reads | `rust-bufreader-raw-read-bypasses-buffer` | A successful `BufRead::fill_buf` on a freshly constructed standard `BufReader` proves the buffer is nonempty. The guarded branch directly reads the remainder through that reader's `get_mut`. | Read through the same `BufReader`, or take the branch only once the buffer is empty. |
| Buffered reader dropped across protocol phases | `rust-bufreader-discards-buffered-input` | A successful `BufRead::fill_buf` proves unread bytes on a freshly constructed standard `BufReader`. The guarded branch immediately calls `into_inner` on the same binding. | Preserve the wrapper, preserve its unread bytes, or hand off the inner reader after draining the buffer. |
| BufRead consumer advances by the wrong count | `rust-bufread-consumes-beyond-buffer` | A successful `BufRead::fill_buf` establishes a literal upper bound. The branch immediately passes a larger literal count to the standard `BufRead::consume` on the same binding. | Advance within the available bound, or use a branch or a reader whose buffer size supplies independent evidence. |
| Temporary file name checked before a separate create | `rust-predictable-shared-temp-file` | A literal child of `std::env::temp_dir` is tested for absence with the standard path API. The branch opens that same path with `std::fs::File::create`. This extends the existing nonexclusive-create rule. | Use atomic `File::create_new`, or create a unique file through a temporary-file API. |
| Buffered writes reordered through raw access | `rust-bufwriter-raw-write-overtakes-buffer` | A negated `BufWriter::buffer().is_empty()` guard proves pending bytes. The branch immediately uses `Write::write_all` through `get_mut` on the same concrete writer, with a byte string beginning with an unescaped visible byte. | Write through the wrapper, use a different sink, or successfully flush before direct access. |
| File cursor shared through cloned handles | `rust-file-clone-seek-overwrites-cursor` | Consecutive statements clone a concrete `File`, successfully seek the original and its clone to different decimal literal offsets with `SeekFrom::Start`, and read the remainder from the original. | Seek to the same offset, keep independent file opens, move the intended seek after the clone's seek, or use positional I/O. |
| Seek or offset arithmetic wraps before I/O | `rust-seek-start-offset-wraps` | Primitive `u64` wrapping addition, subtraction, or multiplication on literal operands is proved to wrap before its result reaches the standard `Seek::seek` as a `SeekFrom::Start` offset. | Use checked arithmetic and handle failure, or supply values whose arithmetic fits. |
| Append mode defeats a positional update | `rust-append-write-ignores-checked-position` | A directly opened standard `File` has effective append mode. A successful absolute seek selects a position, the branch checks that position is below the same file's length, and a nonempty write goes to the same handle. | Disable append for positional updates. A plain append with no in-file position check stays quiet. |
| Whole-map scan for repeated point lookups | `rust-map-scans-for-exact-key` | A loop over a shared standard `HashMap` or `BTreeMap` compares the dereferenced entry key to a binding of the same primitive integer type, then returns that entry's value. | Use `get`. Value queries, custom comparisons and hasher types, or branches that perform another operation remain outside this case. |
| Lookup index rebuilt inside a stable loop | `rust-loop-rebuilds-unchanged-membership-set` | A loop rebuilds a standard `HashSet` through `FromIterator` from an integer literal array or an immutable integer slice parameter. Its sole use is a membership test using the same primitive key type. | Move the set construction outside the loop. Changing input, custom hashers, or observing the set's iteration stay outside this case. |
| Repeated sort to obtain one extremum | `rust-loop-sorts-for-one-extremum` | A loop declares a standard integer vector, sorts it with the standard slice API, and copies its first or last value. These are the only observations of that vector in the loop. | Use `min` or `max`. Observing sorted order or passing a comparator stays outside this proof. |
| Capacity reset defeats scratch-buffer reuse | `rust-loop-reallocates-write-scratch-buffer` | A loop body allocates a standard vector with a positive decimal capacity, copies input bytes into it, and lends it to one standard `Write::write_all` call. The three statements contain its entire lifetime. | Allocate and clear a reusable scratch buffer, or directly write the borrowed bytes. |
| Deep clone on a cache hit | `rust-cache-hit-clones-string-for-read` | A standard map lookup lends a `String` on a `Some` branch. Its direct or immediately bound clone feeds only the standard length or emptiness query. | Borrow the hit. Returning, storing, or mutating an owned value stays outside this case. |
| Fresh formatting allocation in a reused writer path | `rust-format-allocates-before-string-write` | The standard formatting macro builds a string with a single default-format integer argument. The result is borrowed directly by `fmt::Write::write_str` on a concrete standard `String`. | Use `Write::write_fmt` with `format_args!`. Keep ownership when text outlives the write, and preserve behavior for sinks or formatters with different error semantics. |
| Consumer treats WouldBlock or Interrupted as EOF | `rust-read-converts-retryable-error-to-eof` | A standard `Read` implementation returns early for an empty slice. An adjacent match on the same nonempty slice maps `WouldBlock` or `Interrupted` from the standard read to `Ok(0)`. | Propagate the error or handle readiness or retry. An actual zero-byte read or an unrelated error kind stays outside this case. |
| Decompression limit applies only to compressed input | `rust-decompression-limit-applies-to-compressed-input` | A verified `flate2` read decoder receives input wrapped in `Read::take` and feeds a direct `read_to_end` or `read_to_string`. The matched limit applies before decoding. | Apply a decoded-byte budget and handle overflow. A decoder wrapped in an output-side `Take` stays outside this case. |
| Compression encoder released before finalization | `rust-gzip-drop-hides-finalization-error` | An explicit drop of a freshly constructed `flate2::write::GzEncoder` follows a checked write and immediately precedes a successful return. | Observe `finish` or `try_finish`, or transfer the encoder to the owner responsible for completing it. |
| Authenticity error downgraded to an unsigned fallback | `rust-signature-verification-error-becomes-success` | A resolved `ring::signature::UnparsedPublicKey::verify` call from an exact direct registry pin of `ring` 0.17.14 is converted to `true` on success and falls back to `true` on error. Both `map(...).unwrap_or(...)` and `map_or(...)` are covered. | Propagate the verification result or reject on error. Policy-dependent unsigned modes need separate authorization evidence. |
| Truncation occurs before input validation | `rust-file-create-truncates-before-utf8-validation` | `File::create` opens a caller-supplied path, adjacent UTF-8 validation can return an error, and the subsequent standard writer uses those validated bytes on the same handle. | Validate before opening, use exclusive creation for a new file, or stage a replacement and commit it after validation. |
| Metadata checked on one object and used on another | `rust-shared-temp-symlink-check-reopens-path` | A literal child of `std::env::temp_dir` passes a negated standard symlink check based on `symlink_metadata`. The branch independently opens the same bound path. | Open within an owned private directory or enforce the link policy during open, then retain the handle. |
| Child waits for stdin EOF while parent waits | `rust-child-wait-retains-piped-stdin` | A standard command launches `/bin/cat` or `/usr/bin/cat` with piped stdin and no arguments. The same child's stdin is extracted, `Child::wait` is called, and only then is the writer dropped. | Close the extracted writer before waiting. Other executable or framing protocols need independent EOF evidence. |
| Secret passed as a subprocess argument | `rust-command-argument-exposes-credential` | An immutable `std::env::var` result from an explicitly recognized credential key flows directly into `Command::arg`. The same standard command then launches via `spawn`, `output`, or `status`. | Use an approved secret input channel. Arbitrary environment keys and arguments on commands that are never launched stay quiet. |
| Retry duplicates a partially completed write | `rust-short-write-retries-written-prefix` | A standard `Write::write` returns a count that the next branch checks is positive and smaller than the payload. That branch retries the same complete payload on the same writer. | Resume at the observed count, or use `write_all` as the first operation. A retry after zero progress stays quiet. |
| Decoder stalls on a full input buffer | `rust-full-input-buffer-retries-empty-read` | A loop reads a slice suffix after its current fill offset. A zero-byte result at full capacity immediately continues into the same read with the same buffer and offset. | Consume buffered data, grow the buffer, or reject a frame with insufficient buffer space. |
| End-of-stream silently drops a partial frame | `rust-partial-input-frame-reports-clean-eof` | The loop's frame result requires a filled buffer. An earlier branch proves a zero-byte read with a nonempty partial frame and returns clean completion. | Return an explicit truncation error or expose the permitted partial result to the caller. |
| Connect timeout leaves protocol reads unbounded | `rust-connect-timeout-leaves-blocking-read-unbounded` | An adjacent standard blocking read uses the same new TCP socket returned by `connect_timeout`, before configuring a read timeout. | Set an appropriate read timeout or enforce an explicit deadline for the whole request. An intervening configuration step stays outside this case. |
| Framed read assumes one chunk equals one message | `rust-tcp-read-assumes-complete-fixed-width-field` | A read from a typed standard TCP socket returns a byte count. The next statement converts exactly that chunk to a multi-byte integer field with the standard slice-to-array conversion. | Read the exact width or accumulate fragments before decoding. |
| Half-close required before reading a response | `rust-response-read-waits-before-request-eof` | A standard Unix socket pair has a peer thread that drains the request to EOF before writing a nonempty reply. The client directly reads that reply with its write half open. | Shut down the write half after the request or use explicit framing at both ends. |
| Directory iteration ignores entries that failed to read | `rust-directory-verdict-discards-entry-errors` | A standard `read_dir` iterator drops entry errors through `flatten` or `filter_map(Result::ok)`. The function returns the successful `Iterator::all` verdict over the remaining entries. | Propagate entry failures or represent an incomplete result. A contract-approved best-effort scan needs its own result handling. |
| File permission is tightened after a sensitive write | `rust-credential-written-before-private-file-mode` | Known credential bytes are written to a file created under `temp_dir()`. Owner-only permissions are configured through the same handle after the write. | Establish restrictive mode before writing or use a private directory and file creation API. |
| Private creation mode leaves an existing file permissive | `rust-credential-open-private-mode-applies-only-on-create` | Standard Unix `OpenOptionsExt::mode(0o600)` accompanies nonexclusive creation. The same options open a caller path and the handle immediately receives known credential bytes. | Require `create_new` or check and establish the required mode on the opened handle before the write. |
| Sensitive file contents enter panic diagnostics | `rust-panic-discloses-service-account-token` | A standard file read loads the Kubernetes service-account token from its conventional mount path. The next standard panic supplies that exact value as an explicit formatting argument. | Use an opaque or redacted diagnostic. Escaped braces, alternate files, and calls to an unresolved macro stay quiet. |
| Credential comparison bypasses constant-time API | `rust-credential-verdict-uses-byte-equality` | A known environment credential becomes a standard byte slice and is returned as an equality verdict against a caller-supplied byte slice. | Use a constant-time comparison or the approved verifier for authentication. A noncredential source or a comparison used only as an intermediate value stays outside this case. |
| Child process inherits prohibited environment values | `rust-command-reintroduces-removed-credential-env` | The same standard command removes a recognized credential variable, restores its original value from the process environment, and launches. | Leave the removal effective or configure a separately authorized child environment. |
| Command lookup uses an untrusted search path | `rust-bare-command-uses-argument-search-path` | Explicit Unix configuration, a standard command with a bare literal executable name, and a direct assignment from the first command-line argument to that same command's `PATH` before launch. | Use an approved absolute executable path and trusted environment. A different environment key stays quiet. |
| Recursive deletion reaches an unconstrained destination | `rust-recursive-delete-uses-unchecked-temp-path-join` | The first command-line argument flows through a standard `Path::join` against `temp_dir` directly into `remove_dir_all`. | Clean up an owned temporary directory or establish a containment boundary appropriate for the filesystem before deleting. |
| Security decision uses inconsistent path normalization | `rust-path-prefix-checked-before-canonical-open` | A standard lexical prefix check between two distinct `&Path` parameters guards a branch that canonicalizes the incoming path and immediately opens that result. | Resolve the trusted root and the candidate before checking containment. The fixture tests ordering and path identity. |
| Async writer shutdown error discarded | `rust-tokio-buffered-shutdown-error-becomes-success` | A checked asynchronous write uses a typed Tokio `BufWriter`. The function immediately returns success when shutdown on the same writer fails. Identity comes from a direct registry pin of Tokio 1.54.1. | Return the shutdown result. Deliberate abort handling and shutdown through other wrappers need separate evidence. |
| Repeated scatter/gather flattening | `rust-loop-flattens-byte-slices-before-tcp-write` | In a Linux-gated loop, a standard TCP stream writes an owned slice concatenation of borrowed byte parameters. The temporary output is used only by the standard `Write::write_all` call. | Keep the original fragments and advance them across partial vectored writes. Benchmark the alternatives when the fragment size or write behavior matters. |
| Cross-call cache lookup followed by unconditional recompute | `rust-cache-hit-recounts-string-characters` | A standard `BTreeMap<&str, usize>` is queried with a string parameter. The successful branch returns a standard character count of that input, and a miss returns the same count of the same input. | Use the count if the cache is authoritative. Remove the lookup if recalculating is intentional. An intervening operation or a count of a different string stays quiet. |
| Fine-grained blocking pool handoff per chunk | `rust-tokio-spawns-blocking-for-each-stdout-chunk` | A standard byte-slice chunk loop copies each chunk and immediately submits it to Tokio 1.54.1 for a stdout write. The loop observes both join and write results before starting the next iteration. | Batch the ordered write where the caller can accept the corresponding cancellation and buffering behavior. A deliberately detached submission stays outside this rule. |
| Sparse ID range converted to dense storage | `rust-sparse-ids-size-dense-byte-vector` | An immutable literal `usize` array supplies both the maximum used to resize a new byte vector and every index in the immediately following marking loop. The resize must reach at least 16,384 slots and at least 128 slots per input ID. | Keep only the selected keys or compact the index when callers allow it. Smaller, denser, or unproved ranges stay quiet. |

The I/O checks track buffer state and path identity. Clippy's `unused_io_amount` reports ignored short-read and short-write counts. Its `unnecessary_to_owned` implementation checks its recognized borrow, iteration, and argument contexts. The performance rule's trigger is a copied slice used as the base of indexing inside a loop. [Clippy unused I/O amount](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/unused_io_amount.rs) · [Clippy unnecessary ownership](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/methods/unnecessary_to_owned.rs)

The first batch passed 44 native Rust tests and the catalog guidance test. A static CLI review with changed-line filtering, subcategory filtering, and required complete coverage returned one finding per rule on a positive commit and zero on its passing controls. Both fixture revisions are valid Rust.

For buffered output, the existing `rust-temporary-bufwriter` rule covers flush errors on drop. The new proof requires a live buffer and a successful raw-write path. Clippy's `seek_from_current` and `seek_to_start_instead_of_rewind` cover individual seek expressions, while the cloned-file case compares absolute positions across shared handles. [Existing temporary writer rule](../crates/core/rules-builtin/rust/correctness/rust-temporary-bufwriter.yml) · [Clippy seek lint declarations](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/methods/mod.rs#L3575)

The second batch passed all 46 native Rust tests. The CLI reported both expected findings, zero on the passing controls, and the shared-cursor finding when only the intervening seek changed. The CLI catalog and guidance list agreed on all 927 native rules. Runtime fixtures confirmed the byte ordering and shared cursor.

The buffered-output case needs buffer-state and alias tracking to extend across statements and helper calls. The file-cursor case needs an interprocedural handle model and a supported platform contract for effects beyond the adjacent local sequence.

Rust's arithmetic overflow diagnostics cover overflow in ordinary primitive arithmetic. The offset rule models the value of explicitly wrapping methods when it reaches a seek. Clippy's `arithmetic_side_effects` focuses on potentially panicking arithmetic, and the existing `rust-write-to-read-only-file` rule covers a different file-mode condition. [Rust overflow diagnostics](https://doc.rust-lang.org/rustc/lints/listing/deny-by-default.html#arithmetic-overflow) · [Clippy arithmetic side effects implementation](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/operators/arithmetic_side_effects.rs) · [Existing file-mode rule](../crates/core/rules-builtin/rust/correctness/rust-write-to-read-only-file.yml)

The third batch passed all 48 native Rust tests. Current CLI replays returned all nine expected findings and zero across the three passing controls. The mode-only diff reported the issue at the unchanged write. The catalog and guidance list agreed on 929 native rules. Runtime fixtures confirmed the wrapped seek value and the difference between append and overwrite.

The offset case needs range tracking for variables, signed arithmetic, and arithmetic across helper boundaries. The append case needs equivalent proof of overwrite intent for other guard shapes and mode tracking for builders crossing bindings or platform-specific APIs.

Clippy's `manual_find` suggests an iterator search for compatible loop shapes. Its current implementation requires a single bound pattern variable. The map rule uses both entry bindings to prove the lookup can use the map's index. The set rule checks loop-invariant input and how the resulting collection is used. [Clippy manual find implementation](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/loops/manual_find.rs)

The fourth batch passed all 50 native Rust tests. Both collection rules completed native CLI replay with one expected finding and a clean control each. The ordinary diff reported the same findings. A complete diff also passed for the set in isolation. On the map fixture, the separate call-sequence analyzer reported incomplete tuple-binding analysis for `rust-discarded-remove-file-result` and `rust-tokio-blocking-task-detached`. The catalog and guidance list agreed on 931 native rules.

Extending these checks to user-defined keys requires proof that their equality and hashing or ordering agree with the lookup. Set builds across functions or aliases require a loop-invariant data-flow proof.

Clippy's `unnecessary_sort_by` simplifies the sorting call itself. The extremum check instead proves how the sorted result is used. The scratch-buffer check follows allocation and reuse across a loop, while Clippy's `reserve_after_initialization` covers allocation setup and `slow_vector_initialization` covers recognized zero-filling sequences. [Clippy sorting implementation](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/methods/unnecessary_sort_by.rs) · [Clippy reserve lint](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/reserve_after_initialization.rs) · [Clippy zero-initialization lint](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/slow_vector_initialization.rs)

The fifth batch passed all 52 native Rust tests. The complete CLI diff returned both expected findings and zero on the passing controls. A diff that changed only which element was read surfaced the finding at the unchanged sort. The catalog and guidance list agreed on 933 native rules. Runtime checks confirmed equivalent results for the minimum and equivalent output bytes for the scratch-buffer control.

The sort case needs receiver type resolution for unqualified slice methods and effect summaries for custom comparators. The scratch case needs an ownership and escape proof for longer loops, plus a memory budget when retaining capacity changes the repository's memory policy.

Clippy's `redundant_clone` covers cases where an owned original can be moved. The cache case starts with a borrowed value and proves the result only needs a read. Clippy's `format_push_string` covers `push_str` and `+=`. The new formatting check resolves `fmt::Write::write_str` on a concrete `String`. The retryable-error case follows a specific error arm into success, beyond checking an ignored read count. [Clippy redundant clone implementation](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/redundant_clone.rs) · [Clippy format append implementation](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/format_push_string.rs)

The sixth batch passed all 55 native Rust tests. Native CLI replay and the subcategory-filtered diff each reported three expected findings and zero on the passing controls. The isolated formatting diff also passed with complete coverage. The combined fixture exposed existing call-sequence coverage limits for conditional bindings and Rust control flow. The native Rust resolver now distinguishes a match guard's pattern bindings from names only referenced by that guard. The catalog and guidance list agreed on 936 native rules.

Extending the allocation cases to user-defined values, formatting traits, and sinks requires borrow-use or error-equivalence evidence. Extending the read case requires proof that another guard guarantees a nonempty buffer, or local data flow that links the error path through a helper to successful EOF.

The compression rules use tracked source and manifest evidence for exact direct registry pins of `flate2` 1.1.9, 1.1.10, and 1.1.11. They cover conventional `src/lib.rs` and `src/main.rs` entry points and resolve renamed dependency imports. Clippy's ignored-I/O-amount lint checks whether callers handle transferred byte counts. The compression checks concern limit placement and errors discarded during finalization. [Clippy unused I/O amount implementation](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/unused_io_amount.rs) · [flate2 read decoders](https://docs.rs/flate2/1.1.11/flate2/read/index.html) · [Gzip encoder finalization](https://docs.rs/flate2/1.1.11/flate2/write/struct.GzEncoder.html#method.try_finish)

The seventh batch passed all 57 native Rust tests. CLI replay found both expected issues and clean controls for each of the three supported releases. The CLI catalog and guidance list agreed on 938 native rules. Runtime fixtures reproduced both behaviors on all three releases. The native CLI replay completed without invoking Cargo, rustc, or Clippy.

Decompression rules for helper pipelines, asynchronous decoders, and other crates need equivalent API and limit-placement evidence. Workspace inheritance, version ranges, nonconventional module paths, and dependency overrides need additional dependency-resolution evidence. Encoder drop at an implicit scope exit requires a lifetime and result-flow proof beyond the adjacent explicit drop.

Clippy's `map_unwrap_or` can simplify the first signature-result expression to `map_or`. The native rule proves that the error path still produces a successful verdict in either expression. The file check follows the truncating `File::create` and fallible validation across statements and ties both to the write. [Clippy map and fallback implementation](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/methods/map_unwrap_or.rs) · [ring signature verification](https://docs.rs/ring/0.17.14/ring/signature/struct.UnparsedPublicKey.html#method.verify) · [Rust file creation semantics](https://doc.rust-lang.org/std/fs/struct.File.html#method.create)

The eighth batch passed all 59 native Rust tests. CLI replay detected both signature fallback forms and the truncation sequence, with zero findings on all three passing controls. The native replay completed without invoking Cargo, rustc, or Clippy. A complete changed-line diff found the truncation and kept the passing control quiet. Adding only the validation and transfer surfaced the issue at the unchanged open. The runtime fixture verified preservation of an existing file when validation occurs first. The CLI catalog and guidance list agreed on 940 native rules.

Extending the verification check requires API evidence for other signature or MAC libraries, dependency resolution for ranges and workspace dependencies, and a trust-policy contract for data-dependent unsigned modes. Extending the file check requires tracking effective open options, validation through helpers, and cleanup or rollback across branches.

Clippy's `zombie_processes` looks for a child with a missing wait. The new subprocess check follows an existing wait and the pipe it can no longer close. For the path and credential cases, standard library type checking verifies the calls. AutoReview follows the two pathname resolutions and the origin of the launched argument. [Clippy zombie process implementation](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/zombie_processes.rs) · [Child wait and stdin](https://doc.rust-lang.org/std/process/struct.Child.html#method.wait) · [Standard filesystem race guidance](https://doc.rust-lang.org/std/fs/index.html#time-of-check-to-time-of-use-toctou)

The ninth batch passed all 62 native Rust tests. Native CLI replay and a complete changed-line diff both found the three expected issues and stayed quiet on the passing controls. Changing only the directory surfaced the finding at the unchanged open. The close-before-wait control exited successfully, and the CLI catalog and guidance list agreed on 943 native rules. The native replay did not invoke Cargo, rustc, or Clippy.

Broader pathname checks need a declared directory trust model and evidence for platform-specific open flags. Other subprocesses need a declared termination protocol or verified program semantics. Additional credentials and accepted secret channels need repository policy once they depart from the explicitly recognized environment keys.

Clippy's `unused_io_amount` checks whether code observes the transferred byte count. These checks use code that binds and tests the count, then prove what happens to an existing prefix, a full buffer, or an incomplete frame. [Clippy unused I/O amount implementation](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/unused_io_amount.rs) · [Rust read contract](https://doc.rust-lang.org/std/io/trait.Read.html#tymethod.read) · [Rust write contract](https://doc.rust-lang.org/std/io/trait.Write.html#tymethod.write)

The tenth batch passed all 65 native Rust tests. Native CLI replay and complete changed-line review found the three expected issues and stayed quiet on the passing controls. A change to the short-write guard alone reported the issue at the unchanged retry. Runtime fixtures reproduced the duplicated prefix, repeated empty reads, and silent partial-frame discard. The catalog and guidance list agreed on 946 native rules. The replay completed without invoking Cargo, rustc, or Clippy.

The new rules require adjacent source evidence. Shared readers, retries across helpers, asynchronous buffering, and protocols that permit replay or partial tails need an equivalent ownership or protocol proof.

A standard connection timeout covers establishment. A socket read timeout or request deadline covers a different phase. Clippy's `unused_io_amount` covers ignored byte counts. The fixed-width check requires the count to be used and connects it to a single TCP chunk. The socket-pair rule proves the EOF dependency from both endpoints in the same function. [TCP connect timeout](https://doc.rust-lang.org/std/net/struct.TcpStream.html#method.connect_timeout) · [TCP read timeout](https://doc.rust-lang.org/std/net/struct.TcpStream.html#method.set_read_timeout) · [Unix socket shutdown](https://doc.rust-lang.org/std/os/unix/net/struct.UnixStream.html#method.shutdown)

The eleventh batch passed all 68 native Rust tests. CLI replay and complete changed-line review found all three expected issues and kept the controls quiet. Changing only the connect call reported the issue at the unchanged read. Runtime checks confirmed the default read timeout, the effect of a split TCP field, and a successful exchange after a write-half shutdown. The catalog and guidance list agreed on 949 native rules. The native replay did not invoke Cargo, rustc, or Clippy.

Connection setup through helper calls needs socket-option and deadline tracking. Other decoders need proof of their framing contract, and remote half-close rules need evidence about the peer's protocol.

Clippy's `lines_filter_map_ok` models errors from `BufRead::lines`. The directory rule traces a successful universal verdict from `read_dir`. Clippy's permission check concerns making a read-only permission value writable. The Unix write rules track when owner-only permissions take effect relative to a recognized credential write. [Clippy line iterator implementation](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/methods/lines_filter_map_ok.rs) · [Clippy read-only permissions implementation](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/permissions_set_readonly_false.rs) · [Unix creation mode](https://doc.rust-lang.org/std/os/unix/fs/trait.OpenOptionsExt.html#tymethod.mode)

The twelfth batch passed all 71 native Rust tests. CLI replay and complete changed-line review found the three expected issues and stayed quiet on the passing controls. Changing only the creation flag reported the issue at the unchanged credential write. Runtime fixtures confirmed the filtered error and the mode of an existing file before and after chmod. The CLI catalog and guidance list agreed on 952 native rules. Native replay completed without invoking Cargo, rustc, or Clippy.

Other directory consumers need proof of their completeness policy. Other file-permission paths need effective mode and directory policy evidence, credential propagation through helpers, or supported platform-specific access semantics.

Clippy's `panic_in_result_fn` considers whether a fallible function panics. The native panic rule follows the diagnostic argument to a specific credential file. The equality case identifies a credential verdict and the use of ordinary byte equality. The command case tracks the ordered removal, restoration, and launch, beyond the exit-status checks already in the Rust catalog. [Clippy panic-in-result implementation](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/panic_in_result_fn.rs) · [Kubernetes service-account token configuration](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/) · [Command environment removal](https://doc.rust-lang.org/std/process/struct.Command.html#method.env_remove)

The thirteenth batch passed all 74 native Rust tests. Native CLI replay and complete changed-line review both found the three expected issues and stayed quiet on the controls. Changing only the variable removed by `env_remove` reported the issue at the unchanged restoration. Compile fixtures and dummy inputs checked edition-compatible explicit formatting, the verifier, and subprocess environment ordering. The CLI catalog and guidance list agreed on 955 native rules. The native replay invoked no Cargo, rustc, or Clippy probes.

Broader diagnostic checks need a declared sensitive-file inventory and formatting or redaction evidence. Credential comparisons through helpers need data-flow and a declared authentication contract. Default subprocess inheritance needs an environment allowlist or another explicit repository boundary.

Clippy's `absolute_paths` checks Rust item references. Its `join_absolute_paths` recognizes a string literal that begins with a path separator. The native rules track the command's effective search path, the argument used for recursive deletion, and the path representation used by an explicit containment check. AutoReview's existing executable-origin rule tracks the program value from `argv[0]` or `current_exe`. [Clippy item paths](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/absolute_paths.rs) · [Clippy absolute joins](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/methods/join_absolute_paths.rs) · [Command executable lookup](https://doc.rust-lang.org/std/process/struct.Command.html#method.new) · [Path canonicalization](https://doc.rust-lang.org/std/fs/fn.canonicalize.html)

The fourteenth batch passed all 77 native Rust tests. Native CLI replay and complete changed-line review found the three expected issues and kept the passing controls quiet. Changing only the configured environment key reported the issue at the unchanged command launch. The positive and passing fixtures compiled, and the catalog and guidance list agreed on 958 native rules. Native replay completed without invoking the Cargo, rustc, or Clippy probes.

Other executable lookup forms need target-specific resolution and proof of the effective environment or working directory. Other deletion sources need declared provenance and an ownership or containment contract. Path decisions through helpers need proof that normalization and use operate on the same value. A guarantee against concurrent filesystem changes requires stronger filesystem evidence than canonicalization order.

Rust's `unused_must_use` covers discarded results, and Clippy's `let_underscore_must_use` covers explicit wildcard discards. The Tokio check follows the returned success and proves it masks a shutdown that flushes the same buffered writer. Clippy's `unused_io_amount` covers ignored partial-write counts. The TCP check finds the preceding concatenation and uses Linux's native vectored path as evidence of an alternative. [Clippy wildcard discards](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/let_underscore.rs) · [Clippy unused I/O amount](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/src/tools/clippy/clippy_lints/src/unused_io_amount.rs) · [Tokio buffered shutdown implementation](https://docs.rs/tokio/1.54.1/src/tokio/io/util/buf_writer.rs.html) · [Linux vectored I/O implementation](https://github.com/rust-lang/rust/blob/61893d56367670287cae0462cb6618d050a27b2f/library/std/src/sys/fd/unix.rs)

The fifteenth batch passed all 79 native Rust tests. Catalog and help checks agreed on 960 native rules. Native CLI replay found both expected issues, stayed quiet on the passing cases, and invoked none of the Cargo, rustc, or Clippy probes. Complete changed-line review also found both issues, stayed quiet when the code returned the shutdown result and wrote the slices directly, and surfaced the unchanged shutdown finding when only the manifest pin changed. The full diff path uses its existing Cargo and Clippy analyzers for Cargo projects.

Runtime fixtures confirmed that the buffered write can succeed before shutdown reports a flush-time error, and both the flattening and vectored implementations delivered the same bytes in order over Linux loopback. Native replay passed on the vectored control. Full diff reported incomplete call-sequence coverage for two unrelated rules on that control, so the complete changed-line run used the verified direct-write control.

Shutdown across helpers, other Tokio versions, or other stream types needs dependency and completion evidence. Other targets and writers need evidence that their vectored API is supported and preserves the required write behavior. Any throughput claim needs representative measurements.

Rust's unused-variable lint can identify an unused hit binding. Clippy's `if_same_then_else` compares identical branch bodies. The cache rule connects an early return and the fallthrough to a pure traversal of the same value. The existing `rust-tokio-blocking-task-detached` check covers a discarded task handle. Here the handle is observed, and the rule identifies serialized submissions and a copy for each chunk. [Clippy identical branches](https://rust-lang.github.io/rust-clippy/master/index.html#if_same_then_else) · [Tokio blocking task semantics](https://docs.rs/tokio/1.54.1/tokio/task/fn.spawn_blocking.html)

The sixteenth batch passed all 81 native Rust tests. The CLI catalog and help checks agreed on 962 native rules. Native replay found both issues, stayed quiet on the passing controls, and invoked none of the Cargo, rustc, or Clippy probes. Runtime fixtures verified the character count on cache hits and misses and successful ordered stdout writes. Complete changed-line review matched both rules and the passing controls, including a manifest-only positive for the blocking task. The broader diff reported incomplete call-sequence analysis on the fixture that bound the conditional cache value, so the complete run used a wildcard hit pattern and a control that removed the unused lookup.

Other cache cases need proof of the repeated computation, cache coherence, and the behavior of the hit path. Other blocking loops need evidence of sink identity, backpressure and shutdown contracts, and workload measurements for a throughput claim.

Clippy's `slow_vector_initialization` addresses zero-fill syntax. Its `large_stack_arrays` addresses stack array size. The sparse-ID rule follows an explicitly typed ID array to a heap vector's extent and confirms that the same array supplies the marked positions. Runtime inputs need a recoverable ID ceiling or cardinality evidence before the scanner can establish the same ratio. [Clippy zero-fill lint](https://rust-lang.github.io/rust-clippy/master/index.html#slow_vector_initialization) · [Clippy stack arrays](https://rust-lang.github.io/rust-clippy/master/index.html#large_stack_arrays) · [Standard vector resizing](https://doc.rust-lang.org/std/vec/struct.Vec.html#method.resize)

The seventeenth batch passed all 82 native Rust tests. Native CLI replay and complete changed-line review found the issue and kept the passing controls quiet. Changing only the largest ID reported the issue at the unchanged resize. The runtime fixture confirmed that 32,769 byte slots and three keyed entries represented the same selected IDs. Catalog and help checks agreed on 963 native rules. Neither of the two scanner runs invoked the Cargo, rustc, or Clippy probes.

## Rust lifecycle and performance delivery

These checks apply to source that establishes the stated API, ownership, and statement order. The evidence rules use artifacts produced by application CI for the exact merge base and head.

| Candidate | Rule and source or artifact proof | Passing control and scope |
| --- | --- | --- |
| MPSC drain holds its own permit | `rust-tokio-mpsc-drain-waits-on-local-permit` follows one newly created bounded Tokio channel through a checked reservation, receiver closure, and an empty drain in the same task. The permit is explicitly dropped after the drain. | Release the permit before draining. Escaped permits, previously populated channels and other receive APIs need additional ownership evidence. |
| Buffered output is dropped | `rust-tokio-buffered-writer-drops-pending-output` proves one literal write fits inside a newly allocated Tokio `BufWriter` buffer. The same function reaches a success return while owning the written buffer. | Flush or shut down and observe the result. The existing standard-library temporary-writer pattern and the rule for discarded Tokio shutdown errors retain their coverage. |
| Recreated interval cannot pace the loop | `rust-tokio-interval-restarts-before-delayed-tick` proves a local Tokio interval with a positive literal period is constructed and ticked once per iteration. | Retain the interval or await more than its first tick. Existing zero-interval coverage owns zero periods. |
| Disabled select branch starts a task | `rust-tokio-select-disabled-branch-spawns-task` resolves a direct Tokio spawn call in an arm with a literal false guard. | Put spawn in the deferred body of an async block. Nonliteral guards need proof of the disabled path. |
| Open tracker prevents shutdown wait | `rust-tokio-task-tracker-waits-before-close` proves the selected tracker was created locally, remains open, and neither transfers nor captures another closer before the wait. | Close that tracker before waiting. Unresolved aliases, callbacks, or indirect closer ownership are outside this matcher. |
| Tower clone is called without its readiness check | `rust-tower-calls-clone-after-ready-on-original` binds the ready call to a typed `ConcurrencyLimit`, then follows the immediate clone into `Service::call`. | Call the original instance or check readiness on the clone. Other Tower services need a resolved readiness reservation contract. |
| Savepoint commit leaves its parent uncommitted | `rust-sqlx-savepoint-commit-drops-parent-transaction` binds a checked SQLx write to an explicit nested transaction, then follows the checked savepoint commit to a successful return that drops its parent. | Commit or transfer the outer transaction. The existing SQLx pool rule owns writes sent through the parent pool rather than an active transaction. |
| Select restarts a partial write | `rust-tokio-select-restarts-write-all` relates a new `write_all` on a known Tokio writer to a competing Tokio timer or yield arm that explicitly continues the enclosing loop. | Retain the write future or track the write offset. The existing `read_exact` rule covers the corresponding read boundary. |
| Small view retains a large allocation | `rust-bytes-view-retains-over-budget-allocation` compares a matching workload and declared retained-byte budget. Evidence establishes that the small view is the last owner of the backing allocation at the retention point. | Copy the small view into independent storage or release it before the measured point. Require the resolved bytes version, ownership measurement and application budget from CI. |
| Independent requests miss a concurrency budget | `rust-independent-requests-miss-concurrency-budget` compares the same workload and declared concurrency range. Evidence establishes independent operations, permission to overlap them, and a peak concurrency of one despite enough operations to meet the declared minimum. | Use permitted overlap within the upper concurrency bound. Require the named workload, proof of independence, request observations and the declared policy from CI. |

The source triggers depend on valid programs with operation-order or runtime effects. Rust's borrow checker and Clippy's unused I/O, must-use, and lock-across-await checks retain ownership of their existing diagnostics. Validate the runtime behavior separately with the pinned APIs. [Standard tooling boundary](#standard-tooling-boundary)

### Rust performance evidence

Set `artifactChecks.rustPerformanceEvidence` to a repository-relative JSON path that a trusted CI job materializes for review. The scan reads the artifact and uses the existing Git revision comparison. The evidence is version `1` and includes the full `base` merge-base and `head` commit IDs, a nonempty `producer`, and `before` and `after` arrays. Each scope includes `package`, `target`, `profile`, `workload`, and `observations`. Use the same complete scope identifiers, measured operation identities and policy on both sides. An empty observation array records an examined scope without matching sites.

| Observation | Fields beyond `kind` and `site` |
| --- | --- |
| `bytes-view` | `viewBytes`, `retainedBackingBytes`, `maxRetainedBytes`, and `viewIsLastBackingOwner` |
| `sequential-requests` | `requestCount`, `peakInFlight`, `minInFlight`, `maxAllowedInFlight`, and `operationsMayOverlap` |

Give each site a stable `id` and an `at` object with repository-relative `path` and one-based `line`. Use `related` for source locations that affect the measurement or policy. A changed related line can attribute a finding to an unchanged operation. A missing comparable scope or policy change on an affected site yields partial coverage. Only newly observed breaches under the same policy produce findings. Keep production workload inputs and measurements in trusted CI.

Runtime fixtures exercised Tokio 1.54.1 channel permits, writer flushing, the first interval tick, eager spawn evaluation, and cancellation after a partial duplex write. A tokio-util 0.7.20 tracker completed after closure. Tower 0.5.3 demonstrated readiness on the original service and on a separately readied clone. SQLx 0.8.6 with SQLite returned success after a savepoint-only commit and observed the row only in the control that also committed the outer transaction. The bytes 1.12.1 fixture observed release of the backing storage after the last view was dropped. A pair of independent asynchronous requests produced an observed peak of one under sequential awaits and two when overlapped. Application evidence still needs to establish lifetimes, workload identity, and permission to overlap the actual operations.

## Prerequisites for remaining Rust candidates

Each candidate below has an open proof requirement. A repository contract needs to identify the exact operation and supply evidence for the analyzed revision.

| Candidate | Required evidence |
| --- | --- |
| Timed benchmark includes per-iteration setup | Resolve the pinned benchmark framework and timed closure. Identify the constructor or teardown by API and provide the benchmark's operation-only contract. Include a passing end-to-end case whose contract measures setup. |
| Benchmark input collapses to a constant | Supply optimized output or a controlled comparison for the same revision, target, compiler, and profile. Identify the measured body and show the computation is absent or constant-folded. |
| Request concurrency limited to a value above one but below the workload budget | Identify the awaited request sites, the data and state they share, and the repository's concurrency and rate-limit policy. Supply evidence that the lower peak comes from the implementation rather than scheduling variability. |
| Long-lived pin of a pooled buffer blocks reuse | Name the concrete pool, lease and release types, and ownership path through the completion point. Supply pool-reuse observations if the release behavior depends on running callbacks or other owners. |
| File copy assumes metadata preservation | Declare which metadata fields a particular copy must preserve and the supported target filesystems. Supply a before-and-after fixture that exercises each field, including an existing destination where relevant. |
| File mapped before validating its format bounds | Resolve the mapping API and version, the declared file-format layout and source, and the exact offsets and sizes that reach typed access. Establish validation for available bytes and arithmetic on the same mapped range. |
| Archive budget resets for every entry | Name the extraction loop, library and expanded-byte accounting point. Provide the aggregate limit and whether it applies across entries, nested archives, or invocations. |
| Certificate and hostname refer to different peers | Supply the expected peer identity, TLS backend/version, and the connection destination, with declared SNI overrides, proxy behavior, and service aliases. |
| Credential-bearing HTTP request crosses a redirect boundary | Identify the client and version, the sensitive header policy, and the effective redirect callback or forwarding path. Supply a cross-origin fixture establishing which headers reach the redirected request. |
| TLS certificate parse loads only the first required chain entry | Resolve the pinned parser and TLS builder. Provide evidence that the input is a required chain, such as a multi-certificate fixture and server configuration that depends on an intermediate. |
| Untrusted proxy headers accepted as client identity | Declare the trusted proxy hops and resolved middleware order. Supply a direct-client fixture and a trusted-proxy fixture that reach the identity decision. |
| Serving a private file bypasses response cache policy | Identify the protected route, private response body and effective response headers after middleware. Declare whether shared caches are permitted and provide the authenticated response evidence. |

## Delivery plan

| Phase | Deliverable | Acceptance |
| --- | --- | --- |
| 1. Rule-set comparison | Match current AutoReview rule IDs against documented Cargo, rustc, Clippy and ecosystem coverage. Mark complete overlaps as external and note the narrower contribution for partial overlaps. | Keep one detector owner for the same proof. Check documented lint scope before proposing a new native rule. |
| 2. Contextual Cargo impact | Discover tracked workspace and dependency declarations from source artifacts. Compare supplied resolution facts for target and feature-specific checks. Allow explicit build-context overrides. | Exercise manifest-only changes, default feature unification, deleted embedded inputs, renamed local crates, build scripts, target changes, and findings in unchanged importers. Verify visible uncertainty when a build matrix or dependency is unavailable. |
| 3. Tokio, ownership, and I/O proofs | Extend the existing native checkers using resolved identities, task and resource lifetime, and control-flow evidence. Keep grammar and ecosystem versions in test fixtures. | Run each initial checker with a positive, a nearby clean control, distinct owners or same-named APIs, unsupported inputs, and end-to-end diff assertions. |
| 4. Ecosystem adapters | Add focused crate-specific evidence for reqwest, Tower, Axum, Tonic, Serde, SQLx, Diesel, Redis, and tracing. Reuse shared Rust facts and keep library-specific contracts in small adapters. | Pin each supported API shape in fixtures. Preserve intentional error parsing, background supervision, independent pools, and repository policy exceptions. |
| 5. Unsafe, compatibility, and measurements | Bind project CI evidence for unsafe tests, Loom, packaging, semver, MSRV, fuzzing, and performance. Use benchmark and test evidence keyed to the reviewed commit. | Demonstrate passing, failing, and unavailable evidence. Track the exact workload, platform, supported APIs, and toolchain in the report. |

### First native candidates

| Candidate | Starting witness | Clean control |
| --- | --- | --- |
| Task abort completion | The same local JoinHandle is aborted and lost where shutdown requires observed completion. | Abort followed by await, or a supervisor that drains owned tasks. |
| Closed-channel select spin | A terminal recv result reaches a back edge without disabling the ready branch. | Break, return, or a state transition that disables that branch. |
| Child process ownership | Show that a child was moved into a known wrapper whose shutdown branch drops the handle without reaping it. | Wait with an observed status or transfer of the child handle. |
| Partial I/O | A read count is bound and tested, but that guard still permits a short buffer to reach fixed-width decoding. | read_exact or a checked byte count. |
| Unsafe initialization | A bound MaybeUninit aggregate is written only on one branch and a later assume_init can execute on the other branch. | Write before assume_init on every supported path. |
| HTTP decode order | A direct decode of the resolved Response can mask the later rejection of its status. | Status-first decode or a deliberate structured error-body path. |
| Tower readiness | A local service is called after readiness was checked on a different instance. | ServiceExt::oneshot or readiness on the same service. |
| Cargo feature change | A manifest-only edit changes a required feature on an unchanged consumer. | A feature change outside the selected target or unrelated package graph. |

### Coverage and review criteria

- Give a finding a primary span at the operation and a related span at the acquisition, guard, API, or changed artifact that proves the relationship. Compare base and head in equivalent contexts and retain the cause for an unchanged location.
- Treat resolved identity as a requirement for API-specific findings. Textual guesses about method names, proc-macro expansion, unsafe layouts, or cancellation behavior should remain advisory.
- Keep trusted CI execution separate from source review. Cargo builds can execute build scripts and proc macros, and test jobs run the submitted code. Run those steps in the repository's approved CI environment and consume the evidence in review.
- For performance, capture the workload, toolchain, target, profile, sample count, and budget. Verify that the passing control has equivalent behavior.
- Track supported scope, evaluated contexts, findings, clean controls, and incomplete evidence per rule. Use independent historical before/fix pairs to estimate precision and recall. Apply the repository's existing qualification criteria before promoting a check to a merge gate.

[Cargo metadata](https://doc.rust-lang.org/cargo/commands/cargo-metadata.html) · [Cargo features](https://doc.rust-lang.org/cargo/reference/features.html) · [Clippy lints](https://rust-lang.github.io/rust-clippy/master/index.html) · [Tokio select cancellation safety](https://docs.rs/tokio/latest/tokio/macro.select.html#cancellation-safety) · [Miri](https://github.com/rust-lang/miri) · [Loom](https://docs.rs/loom/) · [Cargo semver checks](https://github.com/obi1kenobi/cargo-semver-checks)
