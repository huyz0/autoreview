# Batch 01 qualification

Run these probes in an independent build or CI job. Use a temporary build directory and copy the files so that build products stay outside the source tree.

## Java and Kotlin

Use JDK 21, Maven 3.9.11, and Kotlin 2.3.21. The Kotlin compiler archive SHA-256 is `a8cfc1d62cd4d0de4d04f42575e40135bd620588c17d568a20eb9c7c259af14f`. The Maven manifest pins the framework versions.

```sh
cp Probe.java.fixture Probe.java
cp Probe.kt.fixture Probe.kt
mvn -B -C org.apache.maven.plugins:maven-dependency-plugin:3.9.0:build-classpath -Dmdep.outputFile=classpath.txt
probe_classpath=$(cat classpath.txt)
mkdir classes
javac -Xlint:all -Werror -cp "$probe_classpath" -d classes Probe.java
java -cp "classes:$probe_classpath" Probe
"$KOTLIN_HOME/bin/kotlinc" -Werror -jvm-target 21 -classpath "$probe_classpath" -d kotlin.jar Probe.kt
java -cp "kotlin.jar:$probe_classpath:$KOTLIN_HOME/lib/kotlin-stdlib.jar" ProbeKt
```

## Go

Use Go 1.27.4 and golangci-lint 2.15.0. The gRPC server and pgx protocol peer run in memory.

```sh
cp go.mod.fixture go.mod
cp go.sum.fixture go.sum
cp probe_test.go.fixture probe_test.go
go test -mod=readonly -count=1 -v ./...
go vet -mod=readonly ./...
golangci-lint run --no-config --enable-only=errcheck,govet,staticcheck ./...
```

The pinned controller-runtime package includes a test of the same scheduling branch. Supply envtest 1.32 assets through `KUBEBUILDER_ASSETS` and run it from a disposable copy of the probe module.

```sh
go test -mod=mod -count=1 sigs.k8s.io/controller-runtime/pkg/internal/controller \
  -ginkgo.focus 'should perform error behavior if error is not nil, regardless of RequeueAfter'
```

## Rust

Use Rust and Clippy 1.100.1.

```sh
mkdir src
cp Cargo.toml.fixture Cargo.toml
cp Cargo.lock.fixture Cargo.lock
cp rust.rs.fixture src/main.rs
cargo clippy --locked -- -D warnings
cargo run --locked
```
