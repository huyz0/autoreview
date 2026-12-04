# Go goroutine and URL ownership

The replay reads the immutable Semgrep definitions and Go fixtures at a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2. It runs static AutoReview 76d02c6b687af9d86355f464978c8b7f3fc35bd3 and records exact source hashes, commits, findings and coverage notes. Authored files are syntax-checked with gofmt and come from five isolated modules. The fixture bodies never run.

| Pinned definition | Positive statement | Marked clean statements | Existing native mapping |
| --- | ---: | --- | --- |
| go/lang/best-practice/hidden-goroutine.yaml | 6 | 13, 21 | None |
| go/lang/security/shared-url-struct-mutation.yaml | 26 | 45, 89, 103, 105, 109 | None |

The nearby cancellation detector checks return-path calls to a bound cancel function. Request-context analysis checks where downstream request context comes from. Captured-loop analysis checks a reused loop variable. HTTP server timeout analysis requires timeouts on the serving declaration. None establishes whether a goroutine can complete or whether a URL write crosses a handler's ownership. The exact rule selection calibrates the stock server timeout rule against the unrelated pinned ListenAndServe call at line 117.

Two archived replays across 33 authored anchors produced identical receipts. The separate Go ignored-error checker recorded six pinned and three authored call locations with unmodeled function flow. Their paths and lines are in the receipt.

## Goroutine lifecycle

The pinned positive is a finite asynchronous print wrapper. Go starts the new goroutine independently and the caller continues. Go makes no synchronous API promise for an ordinary function that starts a task. An explicit API contract or bound ownership is needed to diagnose an unstructured start. A name such as Start, a sibling statement, or a goroutine directive alone cannot prove a missing owner. [Go statements](https://go.dev/ref/spec#Go_statements) · [Go goroutine destruction and synchronization](https://go.dev/ref/mem#Goroutine_destruction)

A useful narrower correctness condition is a goroutine that must receive from a fresh, empty channel whose send and close capability is confined to the currently executing goroutine. Its only channel operation is the blocking receive and no path to cancellation or alternate receive exists. This proof is independent of which goroutine runs first. Anchor on the anonymous go statement or the enclosing wrapper declaration consistently. The same proof extends to a uniquely resolved ordinary receive-only helper that immediately receives from its argument. [Go receive operator](https://go.dev/ref/spec#Receive_operator) · [Go close and channel direction](https://go.dev/ref/spec#Close)

| Source and line | Expected interpretation |
| --- | --- |
| background/sample.go 9 | Finite asynchronous wrapper needs a caller-side or API synchronization contract. |
| background/sample.go 13 | The sole goroutine creates a fresh channel and blocks at 16. |
| background/sample.go 20 | A bound helper at 27 immediately receives from the fresh channel handed to it. |
| background/sample.go 29, 39, 50 | The local WaitGroup joins the task, the completion channel escapes to the owner, and the worker exposes the only stop capability, respectively. |
| background/sample.go 59, 69, 77 | Caller context has a cancellation alternative, a local peer closes the channel, and one prefilled buffered value can complete the receive. |
| background/sample.go 85 and 93 | The first transfer is receive-only and leaves send capability local, while the second transfers both capabilities. Keep escape handling quiet until channel direction and sink ownership are implemented. |

The first release can keep the helper and transfer extensions behind exact call and argument binding. The raw finite wrapper, unknown helper behavior, general cancellation reachability and API promises remain external constraints.

## URL ownership across served handlers

Trace a standard ServeMux registration to the exact Server handler that calls ListenAndServe from main. The stock server starts a separate service goroutine for each incoming connection. A handler can thus read and write the same previously allocated URL from two independent invocations. The proof needs a bound net/url pointer identity plus an actual field write and an owning serving chain. It does not rely on what scheduling happens on a given execution. [Go HTTP Server.Serve](https://pkg.go.dev/net/http#Server.Serve) · [Go race rules](https://go.dev/ref/mem)

A pointer alias preserves the URL identity. A value assignment from *URL creates a separate URL value. The URL's Userinfo pointer refers to an immutable value in the standard API. Request.WithContext shallow-copies the request and preserves its URL pointer. Request.Clone separately clones the URL. A normal incoming request's URL starts out request-owned unless code rebinds it to a proved shared pointer. [net/url.URL](https://pkg.go.dev/net/url#URL) · [net/url.Userinfo](https://pkg.go.dev/net/url#Userinfo) · [Request.WithContext](https://pkg.go.dev/net/http#Request.WithContext) · [Request.Clone](https://pkg.go.dev/net/http#Request.Clone)

| Direct server line | Server construction helper line | Expected interpretation |
| ---: | ---: | --- |
| 38 | 42 | Concurrent registered handler writes a field of a package URL through a pointer alias. |
| 44 | 48 | A value copy from an independent read-only shared URL keeps the modified field local. |
| 50 | 54 | Shallow copy retains the ordinary incoming request's local URL. |
| 57 | 61 | Request.Clone deep-copies the URL from the explicit shared wrapper. |
| 64 | 68 | Request.WithContext preserves the deliberately attached package URL. |
| 73 | 77 | Each invocation creates its own mutex, so it cannot synchronize peers. |
| 83 | 87 | The only accesses after initialization share the same package mutex. |
| 95 | 99 | The serving handler hands the package pointer to a uniquely bound same-file mutation helper. |
| 100 | 104 | A uniquely bound factory returns a freshly allocated instance to the handler. |
| 109 | 113 | Stand-alone mutation helper has unknown ownership and no proven serving path. |

The two tables refer to direct-server/sample.go and helper-server/sample.go. The second setup passes the exact local mux to a bound constructor helper that registers handlers and returns the Server holding it. Prefer direct construction initially. Support the second only when the helper's parameter, registrations, return value and call site can all be proved without reassignment or branch-dependent policy. unserved/sample.go:14 exercises an exported handler factory with an escaping handler but no known activation. lookalike-server/sample.go:20 uses local methods with the same names and never enters net/http.

The narrow first implementation can require the direct registration, a stable package allocation, one direct local alias and an unsynchronized assignment. A same-path mutex only establishes protection when the mutex itself is shared and guards every relevant read and write. Optional extensions need separate assertions for a synthetic request's WithContext/Clone identity, request-local locks and same-file mutation helpers. Dynamic mux population, external server activation, deployment concurrency outside the observed source, unknown copies and callbacks transferred to another owner remain outside the proved model.

## Reproduction

~~~bash
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
export AUTOREVIEW_GO_BINARY="$AUTOREVIEW_TEST_GO_BINARY"
export AUTOREVIEW_GO_ERROR_PROBE="$AUTOREVIEW_TEST_GO_PROBE"
python3 /workspace/audit-runtime/supervise.py --timeout 120 -- \
  python3 docs/semgrep-audit/go-ownership-lifecycle/replay.py \
    /workspace/audit-runtime/verified-clis/frontdoor-spring-routing-76d02c6b \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/go-ownership-lifecycle/baseline.json
~~~
