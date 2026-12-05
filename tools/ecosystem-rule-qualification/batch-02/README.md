# Batch 02 qualification

Run the probes with the standard tools outside the scanner. Copy the fixtures
and the build manifests to a temporary directory.

## Java and Kotlin

Use JDK 21, Maven 3.9.11, and Kotlin 2.3.21, as in [batch 01](../batch-01/README.md).
The Maven manifest pins Hibernate, Spring R2DBC, jOOQ, Exposed and the H2 driver.

```sh
cp TransactionProbe.java.fixture TransactionProbe.java
cp ExposedProbe.kt.fixture ExposedProbe.kt
mvn -B -C org.apache.maven.plugins:maven-dependency-plugin:3.9.0:build-classpath -Dmdep.outputFile=classpath.txt
probe_classpath=$(cat classpath.txt)
mkdir classes
javac -Xlint:all -Werror -cp "$probe_classpath" -d classes TransactionProbe.java
java -cp "classes:$probe_classpath" TransactionProbe
"$KOTLIN_HOME/bin/kotlinc" -Werror -jvm-target 21 -classpath "$probe_classpath" -d kotlin.jar ExposedProbe.kt
java -cp "kotlin.jar:$probe_classpath:$KOTLIN_HOME/lib/kotlin-stdlib.jar" ExposedProbeKt
```

## Go

Copy `transaction_test.go.fixture` as `transaction_test.go` alongside the compiled
Go probe files from [batch 01](../batch-01/README.md) and repeat its Go commands.
The in-memory peer sends PostgreSQL's `ROLLBACK` command tag in response to
`COMMIT` so pgx exercises its real error path.

## Rust

Use Rust and Clippy 1.100.1. Both checks use a private in-memory SQLite database.

```sh
mkdir src
cp Cargo.toml.fixture Cargo.toml
cp Cargo.lock.fixture Cargo.lock
cp rust.rs.fixture src/main.rs
cargo clippy --locked -- -D warnings
cargo run --locked
```
