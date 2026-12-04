# Set up Go review

AutoReview runs built-in Go checks and selects [affected Go packages](#compare-affected-packages) on a static diff. The [Go review pack](../packs/go-review) and [golangci-lint profile](#add-go-lint-and-ci-evidence) add optional coverage. See the [full catalog](go-review-plan.md) for check scope, passing controls, and repository-specific requirements.

| Area | Available checks |
| --- | --- |
| Goroutines | The Go companion checks private channel sends with no receiver, channel ranges with no closer, closed-channel spin, waits that deadlock because the receiver holds the worker's mutex, local `WaitGroup` misuse, `errgroup` cancellation and limit changes, and selected worker lifetimes in HTTP handlers and subprocesses. Combine these checks with `-race` and repository leak tests for scheduling and ownership across goroutines. [Concurrency catalog](go-review-plan.md#contexts-goroutines-timers-and-synchronization) |
| Tokio | The Rust rules cover losing a spawned task's `JoinHandle` through timeout, restarting a partially completed `read_exact` from a `select!` loop, and calling `block_in_place` on a current-thread runtime. They also cover detached assertions, discarded join errors in tests, zero-capacity channels, and zero-duration intervals. [Rust review implementation](../crates/core/src/analyzers/rust_review) · [Channel rule](../crates/core/rules-builtin/rust/correctness/rust-tokio-zero-channel.yml) · [Interval rule](../crates/core/rules-builtin/rust/correctness/rust-tokio-zero-interval.yml) |
| Go performance | Static checks cover selected loop allocations and serialization, retained slice backing arrays, and splits used only for counting. For cost on a named workload, bind exact benchmark allocation budgets to CI evidence. [Performance catalog](go-review-plan.md#performance-and-observability) · [Allocation budgets](#allocation-budgets) |

## Register the Go rule pack

From the repository under review, use the path to the pack in a trusted AutoReview checkout. Shadow mode records findings while the project evaluates its local signal. Registration without `--shadow` surfaces the findings in the review.

```sh
autoreview rules packs validate /absolute/path/to/autoreview/packs/go-review
autoreview rules packs add /absolute/path/to/autoreview/packs/go-review --shadow
autoreview diff --base origin/main --head HEAD --static-only --changed-lines
```

The pack checks ZIP, TAR, and zlib writer finalization and whether callers observe errors returned by `os.Mkdir` and `os.MkdirAll`. The writer rules recognize supported receiver aliases, simple cleanup paths, and returned ownership. The separate built-in gzip writer rule applies to its own constructor. Teams that delegate discarded-result checks to `errcheck` can use the pack in shadow mode or make a local pack with the writer contracts they want to surface.

## Compare affected packages

Build the companion tool with Go 1.26 or later. The following example pins Go 1.27.4, the version used by AutoReview CI. Set the two variables to absolute paths to the trusted tool and Go binary.

```sh
cd /absolute/path/to/autoreview/tools/go-review-checks
GOTOOLCHAIN=local go build -mod=readonly -o /absolute/path/to/go-review-checks .
export AUTOREVIEW_GO_REVIEW_TOOL=/absolute/path/to/go-review-checks
export AUTOREVIEW_GO_BINARY=/absolute/path/to/go
```

With those tools available, a diff automatically selects the affected tracked Go modules at the merge base and head. It follows `go.work` membership and local replacements to discover callers in other modules. It also checks package inputs such as embedded files and uses the workspace declared on each revision. The default build context is `linux/amd64` with cgo disabled, no additional build tags, and read-only module resolution. Automatic context names use `auto:linux-amd64:<module>`.

If multiple workspaces claim an affected module, AutoReview reports incomplete evidence for that module. Missing tools or dependencies also produce incomplete evidence. Set `--require-complete` when that evidence should fail the review.

Declare specific build contexts in `.autoreview/config.yaml` to override automatic selection. This example compares a standalone module on Linux and the same module's Windows build within a repository workspace.

```yaml
artifactChecks:
  goReview:
    - name: api-linux-standalone
      module: services/api
      goos: linux
      goarch: amd64
      moduleMode: readonly
    - name: api-windows-workspace
      module: services/api
      workspace: go.work
      goos: windows
      goarch: amd64
      tags: [enterprise]
      inputs: [.github/workflows/api.yml]
      requiredPackages: [example.org/company/api/cmd/server]
```

`module` defaults to `.`. Omit `workspace` for a standalone build with `GOWORK=off`. When a configured workspace is introduced or removed, its missing side uses the standalone module. `tags` lists Go build tags, `cgo` opts in to cgo, and `inputs` lists exact repository paths that should trigger the configured context. `requiredPackages` names import paths that must stay selected by that build context. `moduleMode` accepts `readonly` or `vendor`. The Go command uses local toolchains and offline dependencies during diff analysis. Populate the module cache in a trusted build step, or provide a consistent vendor directory. Workspace members and local module replacements must resolve within each review snapshot.

```sh
autoreview diff --base origin/main --head HEAD --static-only --changed-lines \
  --report-json go-review.json
```

The project check loads build-selected packages and imports at the merge base and head. It includes test variants, local dependency replacements, and selected embedded assets. A changed input can cause a finding in an unchanged importer. The report identifies the build context and links to the changed input. Set `typedChecks: false` in a context to run standard Go vet without the companion's typed checks. A compiler or dependency failure can leave some checks incomplete even when the run identifies the actual compiler diagnostic. To make incomplete evidence fail the job, add `--require-complete`.

Typed checks cover selected scanner, writer, and file lifetimes, canceled retries and `errgroup` contexts, nil and closed channels, unbuffered worker sends without a receiver, local mutex and `WaitGroup` state, signal registrations, known interface types, committed HTTP responses, SQL row and transaction lifetimes, and subprocess wait/pipe order. They also detect a split used only for its count when the separator is a known nonempty constant. Their models focus on locally resolved API calls and provable control flow. The Go tool supplies build-selected files and packages. Ownership transfer through arbitrary helpers and cross-goroutine ordering require additional evidence.

The local file checks link a successful open to an exit that loses the file, or a `File.Name` call to the open whose error still needs checking. The deferred cleanup checks cover a discarded `Close` or `Flush` error on a success return and a deferred assignment that can overwrite an earlier error. Passing controls include direct ownership transfer, read-only cleanup, and `errors.Join`.

The concurrent file write check links two `os.WriteFile` or `ioutil.WriteFile` operations targeting the same path value or constant. The first starts in a goroutine, both appear in one straight-line sequence, and their payloads resolve to different string constants converted to bytes or a nil byte slice. An explicit join, a distinct path, or `WriteAt` with disjoint offsets passes.

The error checks link a stale guard to the fresh error it should check, or an immediate nil error return to the call's failed branch. The filesystem check links a direct sentinel comparison to an OS API that returns `*PathError`. It covers a fixed set of APIs and sentinels and accepts `errors.Is` checks. The fixed-width read check reports integer decoding after a single read into a fresh buffer when the byte count is discarded. Reading with `io.ReadFull` or checking the byte count passes.

The subprocess checks report a read from stdout or stderr after the owning command's successful `Wait`, or a `Wait` that follows launch of a worker immediately reading the pipe. Reading to completion or joining the reader before `Wait` passes. The HTTP check reports a handler that returns immediately after starting a goroutine whose first action writes to the same `ResponseWriter`. Joining the HTTP worker before returning passes.

The HTTP client check links a direct `json.Decoder.Decode` to a later check that accepts one explicit `2xx` status on the same response. It reports when a decode error can mask the status rejection and the decoded value serves as the success result. Checking the status first or using the parsed body to construct the status error passes.

The transaction checks link a direct or deferred `Commit` to a failure return from the same transaction's `Exec`, or a later operation to the rollback or successful commit that ended the transaction. The same-database check links an `Exec` on the parent `*sql.DB` to the transaction it bypasses. It keeps the existing `go-sql-db-write-during-transaction` ID and subcategories, and provides one finding when both checkers identify the same call.

The channel spin check detects receive-only loops that keep running after a local channel closes and its buffer drains. A channel range or a receive that exits when `ok` is false passes the check. The worker check detects an immediate send on a private unbuffered channel that the goroutine receives as an argument or captures in a closure, when no receiver has access to the channel.

The `WaitGroup.Go` check detects an explicit or deferred `Done` inside a sole, straight-line callback that captures the same private group. It uses the actual `sync.WaitGroup` API resolved by the selected Go toolchain.

The mutex checks track read and write lock state for private local mutexes across branches with a known state. They recognize direct `TryLock` and `TryRLock` conditions, including a negated failed attempt. For slices, the checker flags a copy of known nonempty data into a destination with capacity and length zero when the caller discards the element count. A buffer resized to the correct length or an explicit count probe passes.

The mutex and channel deadlock check reports a direct receive while the caller holds a local write lock that its only signaling worker needs. It links the receive to both lock operations. The channel can be buffered or unbuffered because the check proves that the channel starts empty and the worker has to lock before it sends or closes it. Early unlock, a different mutex, and a separately available signal pass.

The `errgroup` limit check reports a constant `SetLimit` immediately after a local group starts a worker whose first action waits on a fresh channel. The worker cannot finish before the limit changes. Setting the limit before launch or after the group has finished passes.

### Declare time semantics

Attach a directive to a function's Go doc comment. A function can declare both contracts. Each finding links the operation to its declaration, including when a diff only adds the directive.

```go
//autoreview:compare-time-instants
func sameInstant(a, b time.Time) bool {
    return a.Equal(b)
}

//autoreview:calendar-days
func nextLocalDay(t time.Time) time.Time {
    return t.AddDate(0, 0, 1)
}
```

`compare-time-instants` checks direct `==` and `!=` on `time.Time` values, including type aliases. `Time.Equal` and direct comparison of two `UTC()` results pass. `calendar-days` checks `Time.Add` with a nonzero constant multiple of 24 hours. `AddDate` preserves calendar-day arithmetic through offset changes. Unannotated functions can intentionally compare representations or measure elapsed durations, and nested callbacks have their own scope. [Time.Equal](https://pkg.go.dev/time#Time.Equal) · [Time.AddDate](https://pkg.go.dev/time#Time.AddDate)

### Library contracts

The typed analyzer resolves the actual package and receiver in each selected Go build. The fixture module pins the dependencies used to verify these cases. [Fixture module](../tools/go-review-checks/testdata/librarycontracts/go.mod)

- **grpc-go v1.75.1** covers a locally owned connection that can leave its function without `Close` or a direct transfer to the caller. A deferred `Close`, explicit close, or return of the connection passes. [ClientConn.Close](https://pkg.go.dev/google.golang.org/grpc@v1.75.1#ClientConn.Close)
- **go-redis v9.7.3** covers pipeline calls whose results and error are discarded immediately before a success return. It also checks `Result` or `Val` reads before the first execution of a fresh local pipeline. [Pipeline.Exec](https://pkg.go.dev/github.com/redis/go-redis/v9@v9.7.3#Pipeline.Exec)
- **AWS SDK for Go v2 S3 v1.78.0** covers a `ListObjectsV2Paginator` loop that discards `NextPage` errors. Handling the error or making an explicit one-page request passes. [ListObjectsV2Paginator.NextPage](https://pkg.go.dev/github.com/aws/aws-sdk-go-v2/service/s3@v1.78.0#ListObjectsV2Paginator.NextPage)

## Add Go lint and CI evidence

AutoReview reads the reviewed project’s golangci-lint configuration through its existing v2 adapter. [The example configuration](../packaging/examples/go-review.golangci.yml) was verified with golangci-lint `v2.15.0`. It enables error, vet, Staticcheck, SQL, response-body, context, and Testify checks. Copy the applicable settings into the reviewed project's `.golangci.yml` and use the pinned version in CI. Run a formatter check in CI for formatting-only feedback.

```sh
golangci-lint config verify
golangci-lint run ./...
golangci-lint fmt --diff
```

The profile's `errcheck` covers a discarded Cobra `Execute` result. For a command whose operational failures must reach a shell script, return the error from `RunE` and handle it at the entry point. A CLI test can inject the same failure and assert a nonzero exit status, the expected stderr message, and any stdout guarantees. Bind that test's CI result to the repository's exit-code requirement. [Bind a repository requirement to CI evidence](#bind-a-repository-requirement-to-ci-evidence)

From a clean CI checkout, run build and behavioral checks and capture results for the exact commit. Write the evidence outside the Git workspace so it stays clean. The companion takes `build`, `vet`, `test`, `race`, `shuffle`, `tidy`, `verify`, and `benchmark` as check names. Use a separate CI context for race testing on a supported platform. `ci` runs repository tests or benchmarks when selected and is intended for a trusted CI checkout. The static diff path type-checks packages and runs analyzers without invoking test bodies.

```sh
"$AUTOREVIEW_GO_REVIEW_TOOL" ci \
  -commit "$GITHUB_SHA" -go "$AUTOREVIEW_GO_BINARY" \
  -module services/api -name api-linux \
  -checks build,vet,test,race,shuffle,tidy,verify \
  > "$RUNNER_TEMP/go-ci-results.json"
```

The command writes the existing AutoReview CI evidence JSON and returns a failing exit status if a requested check fails or cannot run. Bind the relevant check ID, such as `api-linux/go-race`, to a repository acceptance criterion or invariant. Submit the resulting JSON with `--invariant-ci-results` when reviewing that commit. Dedicated CI jobs still own vulnerability advisories, fuzz budgets, schema/API compatibility, integration checks, and workload-specific profiling when those contracts apply to the project.

### Allocation budgets

Select a benchmark by its exact name and give it a maximum `allocs/op`, `B/op`, or both. The benchmark package path is relative to the selected module and defaults to `.`. Use a separate evidence ID prefix for each budget you want to track independently.

```sh
"$AUTOREVIEW_GO_REVIEW_TOOL" ci \
  -commit "$GITHUB_SHA" -go "$AUTOREVIEW_GO_BINARY" \
  -module services/api -name api-encode \
  -checks benchmark -benchmark-package internal/encode \
  -benchmark BenchmarkEncode/record -max-allocs 2 -max-bytes 256 \
  > "$RUNNER_TEMP/go-benchmark-results.json"
```

All three samples must meet the budget. Each runs 100 iterations with `-cpu=1` and reports Go's `-benchmem` metrics. An absent benchmark, incomplete sample set, or missing required metric produces `not-run`. Use separate latency and contention measurements under a representative workload.

### Bind a repository requirement to CI evidence

Add an acceptance criterion to `.autoreview/spec.md` and reference its ID from a task in `.autoreview/plan.md`. For the benchmark above, the acceptance criterion could read `- [AC-1] BenchmarkEncode/record uses at most two allocations and 256 bytes per operation`. Add its check ID to `.autoreview/spec-evidence.yaml`.

```yaml
bindings:
  - criterion: AC-1
    check:
      kind: ci
      id: api-encode/go-benchmark
```

```sh
autoreview spec review --head "$GITHUB_SHA" \
  --ci-results "$RUNNER_TEMP/go-benchmark-results.json"
```

For a project-owned check such as service readiness or migration compatibility, use the same binding with the stable ID emitted by its trusted CI job. The job supplies the full tested commit in `commit` and one entry per check in `checks`. Each entry contains `id`, `status`, and an optional `runUrl`. A failed run makes the criterion unsatisfied. A missing, skipped, cancelled, or `not-run` result, or evidence for another commit, leaves it unverified.

For example, a project that requires stale updates to fail can run `TestUpdateRejectsStaleRevision` and bind the check ID `store/stale-update` to its criterion. This shell example requires `jq` and runs from a trusted, clean checkout. It requires Go to report that the named test passed, so a deleted or skipped test leaves the criterion unverified.

```sh
set -eu
commit=$(git rev-parse HEAD)
test "$commit" = "$GITHUB_SHA" && test -z "$(git status --short)" || exit 2
events="$RUNNER_TEMP/go-stale-update-events.jsonl"
result="$RUNNER_TEMP/go-stale-update-evidence.json"
status=failed
if GOENV=off GOFLAGS= GOTOOLCHAIN=local GOWORK=off "$AUTOREVIEW_GO_BINARY" \
    test -mod=readonly -count=1 -json -run '^TestUpdateRejectsStaleRevision$' \
    ./internal/store > "$events"; then
    status=not-run
    if jq -se 'any(.[]; .Action == "pass" and .Test == "TestUpdateRejectsStaleRevision")' \
        "$events" > /dev/null; then
        status=passed
    fi
fi
if test "$(git rev-parse HEAD)" != "$commit" || test -n "$(git status --short)"; then
    status=not-run
fi
jq -n --arg commit "$commit" --arg status "$status" \
    '{commit: $commit, checks: [{id: "store/stale-update", status: $status}]}' > "$result"
test "$status" = passed
```

[Commit-bound evidence format](../crates/cli/src/commands/spec/evidence.rs) · [Delivery and verification log](go-review-delivery.md)
