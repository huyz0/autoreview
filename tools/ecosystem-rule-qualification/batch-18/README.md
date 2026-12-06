# Batch 18 qualification

Run the fixtures in independent scratch builds. Strip `.fixture` from copied
sources and manifests.

## Spring test transactions

Use OpenJDK 21.0.13, Spring Framework 6.2.12 and H2 2.3.232. Build
`SPRING_CLASSPATH` from the Spring Test, Context and JDBC modules and their
runtime dependencies, including Micrometer Observation 1.14.11. Set
`JUNIT_CONSOLE` to the JUnit Platform Console Standalone 1.12.2 jar.

```sh
javac -Xlint:all -Werror -cp "$SPRING_CLASSPATH:$JUNIT_CONSOLE" CommitOutcomeTest.java
java -jar "$JUNIT_CONSOLE" execute --class-path ".:$SPRING_CLASSPATH" --select-class CommitOutcomeTest
```

The same `afterCommit` effect is registered under Spring's default test
rollback and in a test that commits with `TestTransaction`. JUnit accepts
both tests. Only the committing control exercises the effect.

## Kotlin state replay

Use Kotlin 2.3.21, JDK 21 and kotlinx.coroutines Core and Test JVM 1.10.2.
Set `COROUTINES_CLASSPATH` to the two coroutines jars.

```sh
kotlinc -Werror -jvm-target 21 -classpath "$COROUTINES_CLASSPATH" -d state.jar StateReplay.kt
java -cp "state.jar:$COROUTINES_CLASSPATH:$KOTLIN_HOME/lib/kotlin-stdlib.jar" StateReplayKt
```

The virtual scheduler stops and resubscribes to the same `stateIn` flow.
The decision records the generation it actually receives.

## HTTP response flush

Use Go 1.27.4 and golangci-lint 2.15.0. The loopback server holds both responses
open after trying to flush the same event. A client has one second to receive
it before the handler returns.

```sh
go vet -mod=readonly ./...
golangci-lint run --no-config --enable-only=errcheck,govet,staticcheck ./...
go test -mod=readonly -race -count=2 -v ./...
```

## Tokio worker budget

Use Rust and Clippy 1.100.1. Copy `workers.rs.fixture` to `src/lib.rs`.
Tokio 1.54.1 runs a four-job workload with queue capacity one and a policy
requiring at most two active workers. The virtual clock separates worker
admission from completion.

```sh
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked -- --nocapture
```
