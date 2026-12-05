# JavaScript and TypeScript review plan

Deliver automatic deterministic checks for JavaScript and TypeScript where AutoReview can prove the API, relevant value, and execution context. Link findings to the changed cause, including a manifest or configuration change where the analyzer can establish that dependency. Land the verified changes through a PR, AutoReview, and GitHub CI.

## Tool and rule-set comparison

| Owner | Scope | AutoReview work |
| --- | --- | --- |
| TypeScript compiler | Syntax, assignment and control-flow type errors, configured strictness, module resolution and emit diagnostics | Compare a reviewed change against reviewed source or supplied compiler and resolver evidence. Focus on runtime contracts, affected consumers, and configuration changes with observable effects. |
| ESLint | Language hazards such as unconditional loops, duplicated conditions, unreachable code, invalid Promise executors, and callback forms | Reuse the review semantics in existing rules. Add a finding when a specific API contract and a local flow establish a distinct consequence. |
| typescript-eslint | Typed Promise consumption, unnecessary assertions and conditions, unsafe `any` usage, exhaustiveness, and import conventions | Prefer the configured lint for the same proof. Track library lifecycle, resource ownership, and application invariants separately. |
| Framework tooling | Hooks, Next.js build and runtime boundaries, Angular templates, Vue component checks, accessibility linters | Use installed framework and lint outputs for their diagnostics. Extend verified boundaries, routing or rendering contracts where AutoReview can attribute a change to its cause. |
| Package manager and CI | Peer compatibility, resolved versions, known advisories, effective production bundle, workload measurements | Use existing lockfile and supplied evidence. Require the exact reviewed revision, relevant targets, and tools before enforcing a repository contract. |

The new rules read source and suitable repository artifacts directly. Existing AutoReview integrations can use standard tooling for their own reports. React-specific planning and existing opt-in packs are described in the linked plan. [TypeScript TSConfig](https://www.typescriptlang.org/tsconfig/) · [ESLint rules](https://eslint.org/docs/latest/rules/) · [typescript-eslint rules](https://typescript-eslint.io/rules/) · [React review plan](react-review-plan.md)

## Candidate inventory

Existing checks have a catalog entry. Open candidates need the trigger and passing control described in the last column. Contract candidates also need project policy or runtime evidence for the reviewed revision.

| Area | Candidate | Status | Trigger and passing control |
| --- | --- | --- | --- |
| Language | Async Promise executor | External | ESLint `no-async-promise-executor` owns this syntax. |
| Language | Async callback passed to an incompatible return contract | External | typescript-eslint `no-misused-promises` owns resolved type-level checks. |
| Language | Promise extension result discarded | Existing | TypeScript factory and selected MSW and file-operation checks. The typed lint owns generic floating Promises. |
| Language | Promised digest treated as a byte array | Existing | `javascript-webcrypto-digest-promise-as-array` and its TypeScript counterpart. |
| Language | Type-only import rewritten to a forbidden runtime dependency | Open | Compare runtime edges under the supported module resolver. Pass type-only imports and unaffected entry points. |
| Language | Package exports map loses a supported condition | Contract | Compare exact Node or bundler resolution for declared consumer conditions and supported subpaths. Pass intentional retirements. |
| Async | Race leaves the losing request active | Open | Resolve Promise identity, the timer and the same request's cancellation signal. Pass an aborted or deliberately retained request. |
| Async | Abort cleanup removes a different listener | Implemented | A fresh standard `AbortController` supplies the same locally bound signal to adjacent registration and removal of the abort event. Both sites create separate inline callback functions. Pass one shared callback binding. |
| Async | Timeout timer survives early completion | Implemented | A standard Promise race has a direct Fetch request and a second Promise whose executor discards a resolved Node timer handle. Its callback rejects that same Promise. Pass a retained timer cleared on settlement. |
| Async | Worker termination loses asynchronous completion | Implemented | A standard Node worker is constructed, its termination promise is explicitly discarded, then the same block immediately calls the standard Node exit function with success. Pass awaited termination or natural process completion. |
| Async | Concurrency limiter wraps work already started | Implemented | A callback passed to the resolved default p-limit factory's limiter returns the same locally bound Promise from a preceding standard Fetch call. Pass Fetch construction inside the limited callback. |
| Async | Independent awaits accidentally serialize | Contract | Prove independence and declared overlap, ordering and rate-limit policy. Pass intentional sequencing. |
| Performance | Large zlib callback fanout | Existing | `javascript-zlib-large-callback-loop` resolves the Node API and counts an unbounded submission loop with a large literal bound. |
| Performance | Repeated copy while building a byte buffer | Implemented | A resolved Node `Buffer.alloc(0)` initializes an accumulator. A loop over parameter-supplied chunks replaces it with `Buffer.concat` of the same prefix and current chunk, then returns it. Pass one concatenation after collection or a preallocated destination. |
| Performance | Lookup index rebuilt inside stable loop | Implemented | A loop over parameter-supplied values constructs a standard `Set` of fixed primitives solely to query the current element with `has`. Pass a hoisted set or keys that depend on changing state. |
| Performance | Deep clone before a read-only consumer | Open | Prove clone identity, only use, and whether getters or ownership can change behavior. Pass a clone that escapes or prevents mutation. |
| Performance | Full sort just to select one extremum | Open | Resolve array sort and prove remaining order and mutation are unobservable. Pass custom comparator effects or retained order. |
| Performance | Small view retains a large allocation | Contract | Track typed-array shared backing storage and verify lifetime and size. Pass a copied range or declared retention. |
| I/O | Per-chunk UTF-8 decode resets state | Implemented | One-argument Node file read stream registers a direct data listener that forwards or appends the result of standard UTF-8 decoding on the same chunk. Pass stream encoding or a streaming decoder. |
| I/O | File writes bypass backpressure | Implemented | A fresh Node file writable is immediately used in a synchronous loop over parameter-supplied chunks. The sole write's result is ignored. Pass an observed false result or pipeline. |
| I/O | Pipeline hides asynchronous failure | Implemented | An awaited Node promise pipeline discards rejection in an empty catch callback before returning a literal success object. Pass a propagated rejection or a distinct recovery result. |
| I/O | Sync filesystem call on a request hot path | Contract | Resolve the handler and exact sync API. Require workload and event-loop or latency evidence. Pass initialization or approved bounded work. |
| I/O | Configured byte limit applies before decoding | Implemented | Standard Node file I/O produces a buffer. A preceding guard rejects its compressed byte length above a literal threshold. A resolved synchronous decoder receives that same buffer without an output cap. Pass a configured decoded-byte limit. |
| I/O | Writable finishes after successful response | Implemented | In a resolved Node HTTP server callback, stock file stream end is immediately followed by a 201 response on that callback's response object. Pass observed completion or a 202 queued response. |
| I/O | Fetch status and repeated response body reads | Existing | Native web checks cover JSON decoding before status validation and repeated consumption of the same response. |
| I/O | Header budget leaves body read unbounded | Implemented | A local abort timer feeds the same Fetch request. Consecutive statements clear the timer before awaiting the body on that response. Pass cleanup in finally after body consumption. |
| Security | Disabled TLS peer verification | Existing | Native Node TLS rules cover supported client settings, environment overrides and server TLS minimums. |
| Security | Filesystem paths or evaluation receive request input | Existing | Native request-sink and Node VM checks resolve applicable input and sink APIs in supported shapes. |
| Security | Redirect forwards credentials across origins | Contract | Resolve the client, effective callback, origins, and header forwarding. Supply a cross-origin control that strips credentials. |
| Security | Untrusted proxy headers select identity | Contract | Declare trusted ingress topology and verify middleware order plus direct-client and trusted-proxy fixtures. |
| Security | Secret reaches stdout or structured logs | Implemented | A recognized value from the imported Node process environment feeds a known imported Node console method directly or through an unmodified local initializer. The finding masks both excerpts. Pass an opaque diagnostic. |
| Security | Fixed-time comparison replaced with standard equality | Contract | Identify an authentication verdict and approved verifier. Pass an ordinary non-auth comparison or the approved verifier. |
| Browser | Origin checks around messaging | Existing | Native message receive and outbound `postMessage` checks cover selected origin and source flows. |
| Browser | Object URL escapes without revocation | Implemented | A local binding containing an object URL is immediately overwritten with a second object URL, then revoked through that same binding. Pass revocation of both URLs. Transfers and cleanup in helpers need ownership evidence. |
| Browser | Storage read error becomes authorization success | Contract | Declare the authorization decision and trusted stored identity. Verify refusal for corrupt or unavailable state. |
| Browser | Private content receives shared cache directives | Contract | Link the protected resource to the effective headers and declared cache policy. Pass a private response or public-only content. |
| Framework | Reachable server-only module from a client entry | Existing | Configured React and Next.js runtime import coverage. Extend only with supported resolver evidence. |
| Framework | Hook setup returns inappropriate cleanup | Existing | Native checks cover async and nonfunction setup returns and selected resource ownership. React's lint owns ordering and dependency checks. |
| Framework | Stale query invalidation or optimistic data | Contract | Resolve query, mutation, key and cache scopes. Supply a race or read-after-write fixture and intentional cache policy. |
| Framework | Request transaction uses an unrelated data client | Existing | `prisma-outer-client-write-in-transaction` covers a write to the resolved outer Prisma client inside its interactive transaction. Other clients and intentional cross-client work need exact ownership and transaction evidence. |
| Framework | Route or middleware protection is bypassed | Contract | Identify the route, framework version, resolved middleware and protected resource. Verify allowed and denied requests. |

## Delivery and verification

1. Start with local source evidence for Node I/O. Expand to async lifecycle, collection performance, and browser resources where exact bindings and contextual controls are available.
2. Use changed-line related spans for the relevant declaration, acquisition, guard, callback, or dependency. Report a source-grounded finding only when its required evidence survives aliasing and shadowing.
3. Verify applicable grammars with positive fixtures, API lookalikes, passing controls, and actual CLI replay or diff. Keep the new rules in the native catalog and guidance.
4. Keep unresolved candidates tied to a specific next proof or supplied repository contract. Record exact test and review outcomes before merging.

Node documents streaming UTF-8 state, the writable backpressure signal, and promise pipeline completion. Fetch cancellation remains effective during body reading if the associated signal is aborted. ESLint's generic async and loop checks do not model either file stream contract. [Node string decoders](https://nodejs.org/api/string_decoder.html) · [Node writable write](https://nodejs.org/api/stream.html#writablewritechunk-encoding-callback)

## Verification log

The first batch added `javascript-node-stream-decodes-utf8-per-chunk` and `javascript-node-file-write-loop-ignores-backpressure`. All 94 framework integration tests passed. JavaScript CLI replay and complete changed-line review found both positives and kept their controls quiet. TypeScript integration tests exercised import aliasing, typed parameters, shadowed APIs and backpressure controls. The catalog and guidance describe both rules. Node 24 runtime fixtures demonstrated split-character decoding and a false write result while a write was still pending.

The second batch extends the existing Fetch status and repeated-read rules with deadline ordering on the same response. It extends Node I/O checks with an explicitly handled pipeline rejection that is erased before returning success. Generic Promise lint checks do not track these completion boundaries. [Fetch cancellation](https://developer.mozilla.org/en-US/docs/Web/API/Fetch_API/Using_Fetch#canceling_a_request) · [Node stream promises](https://nodejs.org/api/stream.html#streams-promises-api)

All 95 framework integration tests passed in the second batch. JavaScript CLI replay and complete changed-line review found both rules on their positive fixtures and kept their controls quiet. Changing only the argument to `clearTimeout` reported the issue at the unchanged Fetch body read. Node 24 runtime fixtures demonstrated cancellation during delayed body reading and propagated a synthetic stream failure in the passing controls.

The third batch uses local loop and binding evidence. ESLint's generic loop and expression rules do not trace Node buffer allocation into the next iteration. Membership guidance such as Unicorn's `prefer-set-has` concerns repeated linear membership queries. This check follows the construction of a fresh set inside the loop. Throughput and latency claims still need a representative benchmark. [Node Buffer.concat](https://nodejs.org/api/buffer.html#static-method-bufferconcatlist-totallength) · [Unicorn prefer-set-has](https://github.com/sindresorhus/eslint-plugin-unicorn/blob/main/docs/rules/prefer-set-has.md)

All 96 framework integration tests passed in the third batch. Native CLI replay and complete changed-line review matched both positives and kept their passing controls quiet. Changing only the loop input from a method call to a resolved parameter reported fixed-set reconstruction at the unchanged `new Set` expression. The Node 24 runtime fixtures confirmed the same output bytes and membership decisions for the supported examples.

The fourth batch tracks object URL replacement and callback identity by scope. ESLint and TypeScript can accept both API calls without modeling the resource identity. React's effect checks cover supported effect setups, while these triggers apply to plain JavaScript and TypeScript execution. Project-level cleanup, runtime replacement of platform methods, and ownership transfer need additional evidence. [Object URL cleanup](https://developer.mozilla.org/en-US/docs/Web/API/URL/revokeObjectURL_static) · [Listener removal matching](https://developer.mozilla.org/en-US/docs/Web/API/EventTarget/removeEventListener#matching_event_listeners_for_removal)

All 97 framework integration tests passed in the fourth batch. JavaScript CLI replay and complete changed-line review found the two expected issues and kept their controls quiet. Changing only the object URL replacement reported the issue at the unchanged revocation. Node 24 runtime fixtures confirmed remaining object URL registration and callback identity on an AbortSignal.

The fifth batch covers Node console sinks and callback timers from resolved standard modules. Generic Promise rules do not check live timer handles after a race settles. The detected Promise executor uses an ordinary statement body, leaving executor-return syntax checks to ESLint. Literal-secret checks and configured redaction policies have different evidence from the new runtime environment-to-console trigger. [ESLint Promise executor returns](https://eslint.org/docs/latest/rules/no-promise-executor-return) · [Node timeout lifecycle](https://nodejs.org/api/timers.html#class-timeout) · [Node console API](https://nodejs.org/api/console.html)

All 98 framework integration tests passed in the fifth batch. JavaScript CLI replay and complete changed-line review found both expected issues and stayed quiet on passing controls. Changing only the environment read reported the finding at the unchanged console call. Both finding excerpts stayed redacted. In Node 24 fixtures with a deterministic Fetch stub, the early-settling race kept one timer active, and the passing control cleared it.

The sixth batch covers a configured concurrency limit and an explicit process exit. Generic Promise lints can check whether a Promise is consumed or explicitly discarded. They do not identify that a consumed Fetch started outside a specific limiter, or that a forced exit follows a termination whose result was intentionally discarded. [p-limit callback semantics](https://github.com/sindresorhus/p-limit#limitfn-args) · [Node worker termination](https://nodejs.org/api/worker_threads.html#workerterminate) · [Node forced exit](https://nodejs.org/api/process.html#processexitcode)

All 99 framework integration tests passed in the sixth batch. Native CLI replay found both rules and kept their controls quiet. Changed-line review reproduced the findings and reported the unchanged limiter call when only its factory argument changed. The existing `javascript-node-worker-outlives-owner` call-sequence rule reported one incomplete cleanup path on the forced-exit fixture. The new worker rule completed in native replay. Node 24 fixtures with p-limit 7.2.0 observed a peak of three active requests in the eager case and one in the deferred case. A separate worker fixture observed termination before exit only in the passing control.

The seventh batch distinguishes compressed input length from decoded output size, and ending a writable from successful finalization. ESLint and TypeScript can validate the calls without linking the runtime contracts. The existing Node backpressure rule covers a separate capacity signal on writable writes. [Node zlib options](https://nodejs.org/api/zlib.html#class-options) · [Writable finish event](https://nodejs.org/api/stream.html#event-finish) · [HTTP 201 semantics](https://www.rfc-editor.org/rfc/rfc9110.html#name-201-created)

All 100 framework integration tests passed in the seventh batch. Native replay and complete changed-line review found both issues and kept the passing cases quiet. Changing only the compressed-size guard reported the issue at the unchanged decoder. Node 24 fixtures verified enforcement of a decoded-output budget and successful response ordering with a controlled pending file write.

## Prerequisites for the remaining candidates

The following cases require additional semantic evidence or project facts before they can support a dependable finding. Supply evidence for the reviewed revision and the deployed targets. A source check can establish the trigger when all of the required facts are available in the supported snapshot.

| Candidate | Additional evidence |
| --- | --- |
| Type-only import rewritten to a forbidden runtime dependency | An effective resolver snapshot and a declared forbidden edge for the deployed entry point. Existing Next.js client-to-server checks cover their configured boundary. |
| Package exports map loses a supported condition | The supported conditions and public package subpaths, plus resolver output for the consumer versions and targets. |
| Race leaves the losing request active | Evidence that a competing outcome can win, the losing request must stop, and the signal belongs to the same request. A race that retains the request has a different lifecycle contract. |
| Independent awaits accidentally serialize | The data and side effects shared by both operations, with the concurrency, ordering, and rate-limit policy for the caller. |
| Deep clone before a read-only consumer | The exact clone implementation, reachable consumer uses and ownership requirements, and proof that the cloned shape's getters or serialization behavior cannot affect the result. |
| Full sort just to select one extremum | The key domain and comparator, including NaN, holes, ties or custom effects where relevant. Prove that earlier or later code cannot observe mutation or sorted order. |
| Small view retains a large allocation | The backing allocation size, view bounds, ownership path and a sufficiently long retention interval. Use a heap snapshot or workload evidence for engine-dependent cases. |
| Sync filesystem call on a request hot path | A resolved request handler and API call, its warm-path execution frequency, and the service's event-loop or latency budget. |
| Redirect forwards credentials across origins | The client version and effective redirect callback, the protected header policy, and a test of what arrives at a distinct origin. |
| Untrusted proxy headers select identity | Trusted ingress hops, effective middleware order, and direct-client and trusted-proxy fixtures reaching the same decision. |
| Fixed-time comparison replaced with standard equality | The authenticated value and verifier contract, together with the declared policy for comparisons on that route. |
| Storage read error becomes authorization success | The declared authorization decision, the trusted identity source, and passing fixtures for corrupt or unavailable storage. |
| Private content receives shared cache directives | Effective response headers after middleware and a policy for shared caches on the protected response. |
| Stale query invalidation or optimistic data | Pinned library APIs, key and cache scopes, and fixtures for read-after-write behavior, racing results or rollback. |
| Route or middleware protection is bypassed | Resolved route and middleware identities, the protected resource and expected ordering, plus allowed and denied request fixtures. |
