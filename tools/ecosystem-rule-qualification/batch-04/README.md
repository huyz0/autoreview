# Batch 04 qualification

Run the probes in an independent build directory. The fixtures use private
threads, local sockets, temporary files, and in-memory schedulers.

## Java and Kotlin

Use JDK 21, Maven 3.9.11, and Kotlin 2.3.21 as in [batch 01](../batch-01/README.md).
The Maven manifest pins Reactor and kotlinx.coroutines. Run the Java probe as
a standalone process because its positive control deliberately leaves an
executor deadlocked until the process exits.

```sh
cp LifecycleProbe.java.fixture LifecycleProbe.java
cp CoroutineProbe.kt.fixture CoroutineProbe.kt
mvn -B -C org.apache.maven.plugins:maven-dependency-plugin:3.9.0:build-classpath -Dmdep.outputFile=classpath.txt
probe_classpath=$(cat classpath.txt)
mkdir classes
javac -Xlint:all -Werror -cp "$probe_classpath" -d classes LifecycleProbe.java
java -cp "classes:$probe_classpath" LifecycleProbe
"$KOTLIN_HOME/bin/kotlinc" -Werror -jvm-target 21 -classpath "$probe_classpath" -d kotlin.jar CoroutineProbe.kt
java -cp "kotlin.jar:$probe_classpath:$KOTLIN_HOME/lib/kotlin-stdlib.jar" CoroutineProbeKt
```

## Go

Use Go 1.27.4 and golangci-lint 2.15.0.

```sh
cp go.mod.fixture go.mod
cp go.sum.fixture go.sum
cp lifecycle_test.go.fixture lifecycle_test.go
go test -mod=readonly -count=1 -timeout 1m -v ./...
go vet -mod=readonly ./...
golangci-lint run --no-config --enable-only=errcheck,govet,staticcheck ./...
```

## Rust

Use Rust and Clippy 1.100.1. The Tokio panic caught by the nested-runtime
positive control prints to stderr while the probe succeeds.

```sh
mkdir src
cp Cargo.toml.fixture Cargo.toml
cp Cargo.lock.fixture Cargo.lock
cp rust.rs.fixture src/main.rs
cargo clippy --locked -- -D warnings
cargo run --locked
```
