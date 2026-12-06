# Batch 17 qualification

Run these fixtures in independent scratch builds. Strip the `.fixture`
suffixes when copying the sources and manifests.

## Reactor and Kotlin coroutines

Use OpenJDK 21.0.13 and Kotlin 2.3.21. The pinned dependencies are
`reactor-core:3.7.12`, `reactive-streams:1.0.4` and
`kotlinx-coroutines-core-jvm:1.10.2`. Set `REACTOR_CLASSPATH` and
`COROUTINES_CLASSPATH` to their respective pinned jars.

```sh
javac -Xlint:all -Werror -cp "$REACTOR_CLASSPATH" ReactorGrouping.java
java -cp ".:$REACTOR_CLASSPATH" ReactorGrouping
kotlinc -Werror -jvm-target 21 -classpath "$COROUTINES_CLASSPATH" -d channel.jar UndeliveredResource.kt
java -cp "channel.jar:$COROUTINES_CLASSPATH:$KOTLIN_HOME/lib/kotlin-stdlib.jar" UndeliveredResourceKt
```

The same Reactor input stalls with one active group and completes with four.
The coroutine probe checks the same accepted, undelivered element after
cancellation with and without a cleanup handler.

## Go buffer reuse

Use Go 1.27.4 and golangci-lint 2.15.0. The fixture pins one scheduler processor
and turns off garbage collection during the two checkouts. It requires observed
reuse and compares the original and copied slices after the next borrow writes.

```sh
go vet -mod=readonly ./...
golangci-lint run --no-config --enable-only=errcheck,govet,staticcheck ./...
go test -mod=readonly -count=3 -v ./...
```

## Tokio interval catch-up

Use Rust and Clippy 1.100.1. Copy the Rust probe to `src/lib.rs`. Tokio 1.54.1
runs the same 550 ms paused-clock delay with a 100 ms interval. The fixture
counts only ticks that can be delivered immediately after the delay.

```sh
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked -- --nocapture
```
