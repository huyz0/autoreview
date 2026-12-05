# Batch 06 qualification

Run in an independent build directory. Use JDK 21, Maven 3.9.11 and
Kotlin 2.3.21 as in [batch 01](../batch-01/README.md).
Use the coroutines classpath prepared by [batch 04](../batch-04/README.md)
for the Kotlin probe.

```sh
cp ScopedValueProbe.java.fixture ScopedValueProbe.java
mkdir classes
javac --enable-preview --source 21 -Xlint:all,-preview -Werror -d classes ScopedValueProbe.java
java --enable-preview -cp classes ScopedValueProbe

cp FlowDispatchProbe.kt.fixture FlowDispatchProbe.kt
"$KOTLIN_HOME/bin/kotlinc" -Werror -jvm-target 21 -classpath "$COROUTINES_CLASSPATH" -d dispatch.jar FlowDispatchProbe.kt
java -cp "dispatch.jar:$COROUTINES_CLASSPATH:$KOTLIN_HOME/lib/kotlin-stdlib.jar" FlowDispatchProbeKt
```

The Quarkus probe uses the pinned `quarkus-pom.xml` as `pom.xml`. Copy
`DispatchRoute.java.fixture` to `src/main/java/probe/DispatchRoute.java`.
After `mvn -B -C package`, start the packaged application on loopback with
`-Dfixture.input` pointing to a file containing the text `readable`. Read
`/fixture/loop` and `/fixture/worker` to observe the corresponding dispatch
threads. Stop the test application after collecting both responses.

The Micronaut probe uses `micronaut-pom.xml` as `pom.xml` and
`MicronautRoute.java.fixture` as `src/main/java/probe/MicronautRoute.java`.
Run the probe with the same input file. It starts and closes its own local
server and checks both routes.

```sh
mvn -B -C compile org.apache.maven.plugins:maven-dependency-plugin:3.9.0:build-classpath -Dmdep.outputFile=classpath.txt
java -Dfixture.input="$FIXTURE_INPUT" -cp "target/classes:$(cat classpath.txt)" probe.MicronautRoute
```

Use Go 1.27.4 and golangci-lint 2.15.0. Use Rust and Clippy 1.100.1.

```sh
cp go.mod.fixture go.mod
cp go.sum.fixture go.sum
cp singleflight_test.go.fixture singleflight_test.go
go test -mod=readonly -count=1 -v ./...
go vet -mod=readonly ./...
golangci-lint run --no-config --enable-only=errcheck,govet,staticcheck ./...

mkdir src
cp Cargo.toml.fixture Cargo.toml
cp Cargo.lock.fixture Cargo.lock
cp rust.rs.fixture src/main.rs
cargo clippy --locked -- -D warnings
cargo run --locked
```
