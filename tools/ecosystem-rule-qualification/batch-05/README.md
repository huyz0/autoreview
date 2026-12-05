# Batch 05 qualification

Run the probes in independent build jobs. Services listen on loopback
or use an in-process transport. The Maven manifest and Cargo lockfile
pin the application framework versions.

## Java and Kotlin

Use JDK 21, Maven 3.9.11, and Kotlin 2.3.21 as in [batch 01](../batch-01/README.md).
Jersey logs the attempted late error in the expected failing control.

```sh
cp TransportProbe.java.fixture TransportProbe.java
cp TransportProbe.kt.fixture TransportProbe.kt
mvn -B -C org.apache.maven.plugins:maven-dependency-plugin:3.9.0:build-classpath -Dmdep.outputFile=classpath.txt
probe_classpath=$(cat classpath.txt)
mkdir classes
javac -Xlint:all -Werror -cp "$probe_classpath" -d classes TransportProbe.java
java -cp "classes:$probe_classpath" TransportProbe
"$KOTLIN_HOME/bin/kotlinc" -Werror -jvm-target 21 -classpath "$probe_classpath" -d kotlin.jar TransportProbe.kt
java -cp "kotlin.jar:$probe_classpath:$KOTLIN_HOME/lib/kotlin-stdlib.jar" TransportProbeKt
```

## Go

Use Go 1.27.4 and golangci-lint 2.15.0.

```sh
cp go.mod.fixture go.mod
cp transport_test.go.fixture transport_test.go
go test -mod=readonly -count=1 -timeout 1m -v ./...
go vet -mod=readonly ./...
golangci-lint run --no-config --enable-only=bodyclose,errcheck,govet,staticcheck ./...
```

## Rust

Use Rust and Clippy 1.100.1. Tower uses a paused Tokio clock.
Tonic uses the local health service to record incoming request metadata.

```sh
mkdir src
cp Cargo.toml.fixture Cargo.toml
cp Cargo.lock.fixture Cargo.lock
cp rust.rs.fixture src/main.rs
cargo clippy --locked -- -D warnings
cargo run --locked
```
