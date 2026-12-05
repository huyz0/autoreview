# Java and Kotlin contextual review

Add deterministic JVM findings for API contracts that depend on binding identity, ordered operations, or declared application intent. Select the new source checks automatically when the reviewed source contains the relevant API and evidence. Use revision-matched facts from CI for checks whose trigger depends on resolved configuration, deployment behavior, or workload. The new rule path reads source and available evidence.

## Coverage baseline

| Owner | Existing scope | Delivery boundary |
| --- | --- | --- |
| AutoReview | JDBC and Spring SQL text, generic resource cleanup, future ownership, coroutine cancellation and test scope, Hibernate N+1, Spring proxy behavior, Android network configuration | Extend the existing receivers, call-order and resource evidence where a more specific contract can be proved. |
| javac and Kotlin compiler | Type checking, overloads, nullability diagnostics and other configured compile checks | Use supplied build facts for unsupported resolution and concentrate on the sequence of valid calls and their runtime effect. |
| Error Prone and SpotBugs | Source and bytecode bug patterns including ignored future results and common database resource leaks | Compare each candidate against the tool's exact proof. A cursor invalidated by an execution and a check against the wrong column require their own ordered evidence. |
| Detekt, Kotlin coroutine tooling, and Android Lint | Established coroutine style, cancellation and Android lifecycle patterns | Resolve the specific callback, owner, backing value or resource and compare the exact trigger. |
| Gradle, Spring and ecosystem tools | Effective dependency and app configuration, package compatibility and deployed application observations | Consume trusted CI reports for the reviewed revisions and applicable module, target and profile. |

[Existing JVM coverage matrix](smell-rule-coverage-matrix.md) · [Spring evidence contract](spring-review.md) · [Error Prone patterns](https://errorprone.info/bugpatterns) · [SpotBugs patterns](https://spotbugs.readthedocs.io/en/latest/bugDescriptions.html) · [Detekt coroutine rules](https://detekt.dev/docs/rules/coroutines/)

## Candidate ledger

| Candidate | Initial trigger and passing case | Status |
| --- | --- | --- |
| JDBC null check applies to the wrong column | Adjacent JDBC getters read distinct literal columns on one result set. A ternary tests the null state to return null or the first getter's saved primitive. Pass a null check immediately after the relevant read. | Java implemented. Kotlin needs equivalent binding and expression proof. |
| JDBC statement reexecution closes a live result | An explicitly typed result captures the first execution, the resolved statement executes again, and the next return consumes the first cursor. Pass a different statement or completed consumption first. | Java implemented. Kotlin needs equivalent binding and expression proof. |
| NIO partial write loses pending bytes | The same buffer retains bytes after a proved partial write, then is cleared before another read. Pass draining or compacting the retained bytes. | Planned. |
| Streaming HTTP body leaks on an error response | Resolve JDK `ofInputStream` and a direct error path that abandons the returned body. Pass closing, draining or transferring the same body. | Planned. |
| CompletableFuture cancellation is treated as producer shutdown | A resolved supplier uses a resource closed immediately after cancellation. Pass observed producer completion or cooperative cancellation with verified cleanup. | Planned. |
| Kotlin timeout loses an acquired resource | A known closeable is returned through a resolved `withTimeout` block and cleanup begins only outside it. Pass ownership established before crossing the timeout boundary. | Planned. |
| Kotlin callbackFlow unregisters the wrong listener | Track registration and `awaitClose` on a recognized owner, and establish different callback or target identities. Pass matching release on the same owner. | Planned. |
| Kotlin StateFlow mutates a published collection in place | Track a resolved mutable collection obtained from StateFlow and returned to the same flow after mutation. Pass a new snapshot with the update. | Planned. |
| Compressed-input limit leaves decoded output uncapped | Resolve stock decoder, input-side limit and the same unbounded decoded consumer. Pass a limit on decoded bytes. | Planned. |
| Archive budget resets for each entry | Resolve extraction, expanded-byte accounting, and a declared aggregate budget spanning exact entries or nested archives. Pass accounting across that boundary. | Requires extraction/API and aggregate policy evidence. |
| Async operation retains a reused buffer view | Prove shared backing storage, reuse before a resolved consumer finishes, and the same captured view. Pass a copy or observed completion before reuse. | Planned. |
| JDBC batch success sentinel treated as failure | Trace flags from a resolved batch call. Show the code treats `SUCCESS_NO_INFO` as execution failure under a driver contract that permits it. Pass handling both JDBC sentinels or explicit exact-count verification. | Requires an exact result shape and driver or application evidence for broader forms. |
| Kafka acknowledges before a database commit | Resolve the write, effective transaction completion and acknowledgment order under the listener configuration. Pass acknowledgment after commit or a documented alternative delivery contract. | Compare with existing Spring Kafka evidence before adding coverage. Needs deployed acknowledgment and transaction evidence. |
| Reactor retry repeats an external write | Resolve the resubscribed publisher, mutating operation and absence of a replay-safe contract. Pass idempotency evidence or retry limited to a replay-safe path. | Requires operation ownership and retry policy. |
| Android coroutine retains a Fragment view | Identify the actual view use, owning scope, and the view's destruction path. Pass view-scope cancellation or balanced release. | Requires resolved lifecycle ownership and comparison against the installed Android Lint rules. |
| Gradle repository change reroutes an internal dependency | Compare effective repository selection, content filters and a known internal coordinate. Pass the same approved origin or a declared migration. | Requires before-and-after Gradle resolver evidence and origin policy. |
| Published JVM artifact drops a consumer signature | Compare the published API in matching artifacts and a declared supported consumer. Pass preserved signatures or an approved breaking release. | Reuse binary compatibility checks. Requires before-and-after artifacts and consumer or release policy. |

## Verification and delivery

For every new source rule, exercise exact binding identity, an adjacent passing control, catalog guidance, native CLI replay, and changed-line diff causality. Test compatible Java and Kotlin shapes independently. Record supported shapes and incomplete coverage. For external evidence, compare the same revision, module, target, and settings on each side. Run AutoReview on the delivery PR, address actionable findings and wait for GitHub CI before merging to main.

## Verification log

The first batch added `java-jdbc-was-null-checks-later-column` and `java-jdbc-statement-reexecution-closes-result`. All 101 framework integration tests passed. Native CLI replay and complete changed-line review found both positives and kept their controls quiet. Changing only the receiver of the intervening getter reported the finding at the unchanged `wasNull` test. The catalog and rule help included both checks. Java 21 and H2 2.3.232 fixtures confirmed both JDBC behaviors. The initial triggers use adjacent source statements, explicit Java receiver types, and the same resolved bindings.

[ResultSet null state](https://docs.oracle.com/en/java/javase/21/docs/api/java.sql/java/sql/ResultSet.html#wasNull()) · [Statement lifecycle](https://docs.oracle.com/en/java/javase/21/docs/api/java.sql/java/sql/Statement.html)
