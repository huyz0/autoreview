# Batch 19 qualification

Build the copies in independent scratch directories. Strip the `.fixture`
suffixes when copying sources and manifests.

## Avro reader interpretation

Use OpenJDK 21.0.13. Set `AVRO_CLASSPATH` to Avro 1.12.1, Jackson Core,
Annotations and Databind 2.18.3, Commons Compress 1.27.1 and SLF4J API 2.0.17.

```sh
javac -Xlint:all -Werror -cp "$AVRO_CLASSPATH" AvroInterpretation.java
java -cp ".:$AVRO_CLASSPATH" AvroInterpretation
```

Avro's own schema compatibility check accepts both writer schemas. A pinned
legacy reader interprets the same input value with different timestamp units.

## Compose restoration

Use Kotlin 2.3.21 with JDK 21 and kotlinx.coroutines JVM 1.10.2. Set
`COMPOSE_CLASSPATH` to AndroidX Compose Runtime Desktop, Runtime Saveable
Desktop and Runtime Annotation JVM 1.9.4, AndroidX Collection JVM 1.5.0,
AndroidX Annotation JVM 1.9.1, the pinned coroutines jar and Kotlin stdlib.
The embeddable Kotlin Compose plugin is pinned by `compose-compiler-embeddable.sha256`.
Use the embeddable Kotlin compiler for this plugin, or use the matching
non-embeddable compiler and plugin as documented in [batch 12](../batch-12/README.md).

```sh
java -cp "$KOTLIN_COMPILER_CLASSPATH" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler \
  -no-stdlib -no-reflect -Werror -jvm-target 21 -classpath "$COMPOSE_CLASSPATH" \
  -Xplugin="$COMPOSE_PLUGIN" -d action.jar RestoredAction.kt
java -cp "action.jar:$COMPOSE_CLASSPATH" RestoredActionKt
```

Both fixtures restore the same draft in a new composition and registry.
They compare the number of times the one-shot action actually runs.

## gRPC retry outcomes

Use Go 1.27.4 and golangci-lint 2.15.0. The manifest pins gRPC 1.79.2. The
fixture uses the real gRPC retry service configuration and bufconn transport.
The server models committed effects with a local protected counter and
rejects its first response after updating that counter.

```sh
go vet -mod=readonly ./...
golangci-lint run --no-config --enable-only=errcheck,govet,staticcheck ./...
go test -mod=readonly -race -v ./...
```

## reqwest client lifetime

Use Rust and Clippy 1.100.1. Copy `client_lifetime.rs.fixture` to `src/lib.rs`.
The loopback HTTP/1.1 listener counts accepted TCP connections for four
identical requests made through reqwest 0.12.28 with proxying disabled.

```sh
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked -- --nocapture
```
