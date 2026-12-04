# Go review delivery

[Go review catalog and acceptance cases](go-review-plan.md) · [Go rule pack](../packs/go-review)

The delivery follows the 153 catalog entries. A row closes when a supported check has executable verification, an existing check has matching evidence at its documented scope, or a repository-specific contract has a usable configuration and a verified example. Record the exact unresolved prerequisite for each remaining case. Synthetic fixtures, historical replay, and merge-gate qualification have separate completion criteria.

The five delivery phases have verified baseline implementations and setup instructions. The catalog records the prerequisites for extending each scope or applying repository policy. [Go review setup](go-review.md)

| Phase | Implementation in this workspace | Acceptance |
| --- | --- | --- |
| 1. Go toolchain and evidence | Pinned Go and golangci-lint profile, standard vet evidence in affected packages, and a commit-bound CI command. | Compiler, vet, and configured linter diagnostics surface at their locations. Tool or dependency failures produce incomplete coverage. |
| 2. Opt-in rule pack | ZIP, TAR and zlib writer finalization plus result-use contracts for `os.Mkdir` and `os.MkdirAll`. | Validate the manifest, exercise ordinary static diff and synthetic replay, and verify clean deferred cleanup, returned ownership, and handled errors. |
| 3. Typed local rules | Typed checks for errors, slices, synchronization, cancellation, HTTP response commitment, I/O, subprocesses, and SQL lifetimes. | Resolve actual package/API identities and verify controls for scope, branches, aliases, real cleanup, trailers, and fresh contexts. |
| 4. Affected Go packages | Automatic tracked module and workspace discovery with explicit context overrides. Base/head package facts propagate dependency inputs to affected consumers. | Exercise manifest-only, build-tag, embedded asset, Go-version, and workspace membership changes, required package removal, ambiguous workspace scope, and unavailable dependency or tool evidence. |
| 5. Broader library and policy coverage | Pinned gRPC, Cobra, Redis, and S3 fixtures, scoped concurrency, I/O, HTTP, and time contracts, and a tested adapter example for repository-owned Go tests. The catalog records the evidence or prerequisites for all 153 entries. | Use the catalog's **Open** and **Policy** items to scope additional proofs and checks in each adopting repository. Keep historical replay and merge-gate qualification separate. |

## Verification log

| Coverage | Evidence | Result |
| --- | --- | --- |
| Existing Go baseline | Source and CLI catalog inspection at `697d2974` | Catalog scopes recorded in the assessment. |
| Initial pack feasibility | Baseline build against a temporary Git fixture with full-trust pack registration | Four expected findings through the static CLI, with clean handled cases and acquisition locations for writer findings. |
| Delivered pack | `go_review_pack_runs_and_replays_through_the_cli` | Manifest validation, full-trust diff, and four synthetic before/fix cases passed. |
| Go typed and project tests | `go test ./...` in `tools/go-review-checks` with Go 1.27.4 | Positive and clean controls cover typed API identity, channel control flow, and package selection with module, workspace, build-tag, version, embedded asset, and required-package changes. |
| CLI integration and lint profile | `go_review_project` CLI suite, plus pack integration | Compiler and vet findings, custom findings and related lines, missing evidence, old-side package removal, and pinned `errcheck`, `nilnesserr`, and Staticcheck `SA1032` output passed. |
| Automatic Go build contexts | `go_review_project` CLI suite with tracked Git fixtures | Checked standalone modules, unchanged callers reached through a workspace or local replacement, workspace membership changes, and an embedded asset deletion. Conflicting workspace membership and missing tools reported incomplete coverage. An explicit context resolved ambiguity, and documentation outside the modules produced no Go coverage issue. |
| Existing Go historical replay | `go-tools`, `nokia-helm-cancellation`, `iceberg-go`, `iceberg-atoi-overflow`, `uwas-rename`, `yq-error`, and `yq-multi-error` pinned benchmarks | Eight labeled cases completed with no unexpected or missed lines. These cases cover the existing rules identified in those suites. |
| CI evidence producer | Clean synthetic module with all seven CI checks selected | Build, vet, test, race, shuffle, tidy, and module verification passed under the pinned Go toolchain. The JSON names the exact checked-out commit. |
| Shared checker process regression | `cargo test -p autoreview-core analyzers::typescript_checker --lib` | All 12 checker tests passed after moving bounded execution into the shared process helper. |
| Go performance evidence | Go analyzer and CI tests, the performance-only CLI integration, and the benchmark acceptance-criterion integration | Resolves aliased standard-library split calls and leaves empty or unknown separators alone. A configured allocation budget produced `satisfied`, `not-satisfied`, and `unverified` verdicts for passing, exceeded, and missing benchmarks on the tested commit. |
| Additional lifecycle coverage | Go fixtures and the Go project CLI suite | Synthetic positives and clean controls cover local file ownership, `File.Name` before error checking, discarded finalization errors, overwritten failures, closed-channel spin, and extra `Done` inside `WaitGroup.Go`. They also cover channel ranges, local wait groups, exact `errgroup` identity, and signal cleanup. |
| Read locks, worker captures, group limits, and slice length | Go fixtures and `go_review_reports_file_and_worker_lifecycle_evidence` | Synthetic positives cover wrong-mode release after `TryRLock`, a captured channel with no receiver, a limit change during active work, and a zero-length copy with positive capacity. Clean controls cover valid lock pairing, cancellation and buffering, limits set outside active work, and length-sized copies or explicit count probes. |
| Lock held while waiting for its worker | Go fixtures, bounded synthetic runtime runs, and `go_review_reports_mutex_channel_wait_cycles` | Both positive fixtures reached the Go runtime deadlock detector. Five runtime controls exited successfully. Static controls also covered a cancellation `select`. The CLI reported both receives and their two lock locations under `concurrency.lock-lifecycle`. |
| Unordered writes to the same file | Go fixtures, a synthetic filesystem run, and `go_review_reports_concurrent_whole_file_writes` | The CLI reported three writes with their preceding launch locations under `io.concurrent-writes`. Controls cover ordered writes, distinct paths, shared locking, and disjoint offsets. The filesystem run verified that reversing the execution order changes which payload remains. |
| Error guards, wrapped sentinels, and short reads | Go fixtures and `go_review_reports_lost_errors_and_incomplete_reads` | Synthetic positives link four findings to the earlier guard, fresh call, wrapper-producing API, or ignored byte count. Clean controls cover propagating the current failure, handling an expected error, `errors.Is`, and reading or checking the full byte count. |
| HTTP workers and subprocess pipes | Go fixtures and `go_review_reports_http_and_subprocess_lifetimes` | Synthetic positives link unjoined writes and reads to their launch, pipe acquisition, handler return, or command wait. Clean controls cover joined HTTP workers, a different response writer, a different command, and draining a pipe before waiting. |
| HTTP status checked after decoding | Go fixtures, a synthetic HTTP server, and `go_review_reports_http_decode_before_status_check` | The CLI reported both JSON decodes and their later `200` and `201` checks. Controls include status-first handling, a different response, and intentional error-body decoding. A non-JSON `503` produced a syntax error on the decode-first path and an HTTP status error on the status-first path. Both variants decoded the `200` response. |
| Declared time semantics | Go fixtures, a synthetic runtime test, and `go_review_reports_declared_time_contracts_on_unchanged_operations` | Adding only function comment directives produced four findings with related directive locations. Equivalent instants at different offsets exposed both structural comparisons. Forward and backward elapsed-day arithmetic differed from calendar arithmetic across a daylight saving transition. Controls cover `Equal`, UTC normalization, `AddDate`, and unannotated elapsed-time math. |
| Repository-owned test evidence | Ran the documented `store/stale-update` CI adapter and `autoreview spec review` against four exact commits | A passing named test satisfied the criterion and a failing test left it unsatisfied. Missing and skipped named tests emitted `not-run` and left the criterion unverified. |
| SQL transaction boundaries | Go fixtures and `go_review_reports_sql_transaction_boundaries` | Synthetic positives cover direct and deferred commits on failure, a parent database returned by a factory, and an alias used after commit. Controls cover rollback, unrelated pools, uncertain completion, and transferred transactions. End-to-end tests cover a single finding when typed and built-in checks agree and selection by the existing `persistence.data-integrity` subcategory. |
| Cobra CLI error propagation | Synthetic module with Cobra v1.10.2, Go 1.27.4, and golangci-lint v2.15.0 | A failing `RunE` followed by a discarded `Execute` result produced one `errcheck` finding and exited with status 0. The entry point that handled the error produced zero findings, exited with status 1, and wrote `operation failed` to stderr with empty stdout. |
| gRPC connection ownership, Redis pipelines, and S3 pagination | Synthetic module with grpc-go v1.75.1, go-redis v9.7.3, and AWS SDK Go v2 S3 v1.78.0, plus `go_review_reports_pinned_library_contracts` | The fixtures cover local connections left open after successful acquisition, discarded pipeline errors, queued command reads before execution, and discarded paginator errors inside a loop. Clean controls cover closing or transferring connections, observing pipeline results after execution, and propagating page errors. The CLI reported six findings with related source locations and complete Go project coverage. |
| Go framework regression coverage | `cargo test -p autoreview-core --lib analyzers::framework_checks::go_cancel` and `cargo test --locked --offline -p autoreview-core --test go_transactions` | All 16 existing Go framework tests passed, along with the standalone same-database transaction regression. |
| Call-order regression coverage | `cargo test -p autoreview-core --test call_order_rule_conformance` | All 139 tests passed. |
| Existing Rust and Tokio coverage | `cargo test --locked --offline -p autoreview-core --lib analyzers::rust_review::` | All 37 tests passed, including explicit current-thread blocking, the restarted `read_exact`, and timeout ownership of a local join handle. |
| CLI regression coverage | `cargo test --locked --offline -p autoreview-cli --test cli_integration` | All 128 tests passed, including the Go pack replay. All 22 Go project integration tests, Go vet, and targeted Clippy also passed. |
| Built-in dataflow regression coverage | `cargo test --locked --offline -p autoreview-core --lib analyzers::dataflow_check::` | 93 tests passed. The existing historical promise test stayed ignored. The suite exercised Go typed nil, shared backing arrays, package coverage, and typed result evidence. |
| Final catalog audit | Checked table structure and exact Go IDs against the CLI rule catalog, built-in dataflow, Go and Rust registrations, the pack manifest, and CI check IDs | All 153 entries have a route, acceptance evidence, and a delivery or prerequisite. All 77 explicit Go IDs in the delivery entries resolve. |
| Full Rust workspace attempt | `cargo test --locked --offline --workspace` | The debug build exhausted disk space while linking test binaries. The Go companion and the focused Go CLI suite passed after clearing generated incremental artifacts. |

### Historical replay for `go-review-split-only-to-count`

Open Policy Agent replaced two slice-building counts in `v1/bundle/file.go`. With Go 1.27.4 and the upstream module checksums, the typed checker reported exactly lines 489 and 493 at `7f752af5dfd27d70d9b262905659bc169c65ee44`. It reported zero findings in that file at `94b46726fb10890fadb8a2dce28a5a249159cb06`. [Upstream fix](https://github.com/open-policy-agent/opa/commit/94b46726fb10890fadb8a2dce28a5a249159cb06)

From each checked-out revision, use the built Go review tool with the dependencies already in the module cache.

```sh
GOENV=off GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 GOPROXY=off \
  go vet -mod=readonly -json -vettool="$AUTOREVIEW_GO_REVIEW_TOOL" \
  -autoreview_split_count ./v1/bundle
```

This is one upstream before/fix case. The existing merge gate applies to supported built-in rule kinds with qualifying replay manifests. [Merge-gate criteria](autoreview-directory-layout.md#replayyaml)

### Historical replay for `go-review-owned-file-not-closed`

Minikube's `AppendToFile` used a writable file after a checked open and returned without closing it. With Go 1.27.4 and the upstream module checksums, the typed checker reported one finding at `pkg/util/lock/lock.go:84`, with the return on line 90, at `b651dc8c0aee3954e91ba9f986aa77209eb18a11`. The same package reported zero findings at `1748fc44265dd97c35f88f3ab32782d2c4d3cf03`, which added deferred cleanup. [Upstream fix](https://github.com/kubernetes/minikube/commit/1748fc44265dd97c35f88f3ab32782d2c4d3cf03)

Use the file lifecycle analyzer from each checked-out revision with its dependencies cached.

```sh
GOENV=off GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 GOPROXY=off \
  go vet -mod=readonly -json -vettool="$AUTOREVIEW_GO_REVIEW_TOOL" \
  -autoreview_file_lifecycle ./pkg/util/lock
```

### Historical replay for `go-review-path-error-compared-to-sentinel`

mclone's configuration loader compared an `os.Stat` error directly to `os.ErrNotExist`. With Go 1.27.4 and the upstream module checksums, the typed checker reported one finding at `pkg/config/config.go:63`, with the `os.Stat` call on line 59, at `bef39d5e0a3844670fcc6623b4aa1c93850b1200`. The same package reported zero findings at `0b3547c1037b68898fa7a3248600120a2b3b9cb8`, which used `errors.Is`. This is one upstream before/fix case. [Upstream fix](https://github.com/lucasew-graveyard/mclone/commit/0b3547c1037b68898fa7a3248600120a2b3b9cb8)

Use the error handling analyzer from each checked-out revision with its dependencies cached.

```sh
GOENV=off GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 GOPROXY=off \
  go vet -mod=readonly -json -vettool="$AUTOREVIEW_GO_REVIEW_TOOL" \
  -autoreview_error_returns ./pkg/config
```

### Historical replay for `go-review-process-wait-before-pipe-drain`

FlightCtl's Jira issue solver called `Wait` before joining a goroutine that drained the command's stdout pipe. With Go 1.27.4 and the upstream module checksums, the typed checker reported one finding at `services/gemini.go:275`, with the worker launch on line 235 and pipe acquisition on line 211, at `e168dfc6c4370cd349eefa6fa9df1549c95fe38e`. The same package reported zero findings at `91bbb38f32a4d2a7cc6b81051031afd965eede9f`, which switched the subprocess output to buffers managed by `os/exec`. This is one upstream before/fix case. [Upstream fix](https://github.com/flightctl/jira-ai-issue-solver/commit/91bbb38f32a4d2a7cc6b81051031afd965eede9f)

Use the resource analyzer from each checked-out revision with its dependencies cached.

```sh
GOENV=off GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 GOPROXY=off \
  go vet -mod=readonly -json -vettool="$AUTOREVIEW_GO_REVIEW_TOOL" \
  -autoreview_resource_contracts ./services
```

## Remaining work

Each catalog row has an implemented route, delegated evidence, or a repository prerequisite. The 47 rows marked **Open** identify additional scopes. The 40 rows marked **Policy** require a repository declaration or fixture. A row can carry both markers. [Repository test evidence setup](go-review.md#bind-a-repository-requirement-to-ci-evidence)

The missing-status scope needs a declared accepted status before the code has a status check. For example, the reviewed `getJSON` fix adds the first `200` check before returning the decoder result. Patch inspection supplies a case for the missing-status scope. [Upstream fix](https://github.com/MemeLabs/modbot/commit/e7369aa63a8271b2b124f95444e196c43cc92d1a)

- Expand lifetime proofs for escaping resources, independently scheduled goroutines, locks, and caller-owned contexts. Add independent historical cases for the new native scopes and pack rules.
- Finish adapters for effective retry and timer configuration, gRPC streams, broker acknowledgement, and selected SDK iterators once their supported API versions and contracts are declared. The catalog lists the exact remaining evidence per row.
- Configure production build contexts and project-specific tests in each adopting repository. Authorization matrices, durability requirements, generated outputs, and performance budgets depend on those repositories' contracts.
