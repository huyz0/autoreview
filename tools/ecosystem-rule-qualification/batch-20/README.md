# Batch 20 qualification

Run these probes independently of AutoReview. Copy the sources and manifests
to scratch directories and strip the `.fixture` suffixes for each build.

## Virtual-thread admission

Use OpenJDK 21.0.13. Both configurations submit eight virtual-thread jobs to
the same downstream gate with two permits. Outstanding requests include work
waiting for the downstream resource. The declared cap is four.

```sh
javac -Xlint:all -Werror VirtualFanOut.java
java VirtualFanOut
```

## Kotlin publication variant ownership

Use Gradle 8.13 and JDK 21. The project pins the Kotlin Multiplatform plugin
to 2.3.21 and publishes to two isolated Maven repositories. The JS IR consumer
resolves the same coordinates in each profile. The runner verifies the exact
missing-variant message, successful compilation with the JS publication,
and the unresolved artifact diagnostic when the repository does not contain
the module. The independent Gradle job owns these diagnostics.

```sh
sh run-kmp-publication.sh
```

## Go decoded admission budget

Use Go 1.27.4 and golangci-lint 2.15.0. The same request fits the effective
route's `MaxBytesHandler` guard. A separate JSON decoder processes the
expanded data. The passing profile rejects the body at the decoded limit.

```sh
go vet -mod=readonly ./...
golangci-lint run --no-config --enable-only=errcheck,govet,staticcheck ./...
go test -mod=readonly -race -v ./...
```

## Rust exporter drain

Use Rust and Clippy 1.100.1. Copy `exporter_shutdown.rs.fixture` to `src/lib.rs`.
OpenTelemetry SDK 0.31.0 accepts a sampled span for batch export before the
same application shutdown outcome is observed. The drain is bounded at two
seconds. The sink records export counts without using a network service.

```sh
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked -- --nocapture
```
