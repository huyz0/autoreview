# Batch 03 qualification

Run the programs in independent build jobs. Use disposable local brokers with
one Kafka partition per test topic and a single replica for internal topics.
The Go programs use Kafka 3.9.1 and JetStream in NATS Server 2.11.6.
The Java and Rust programs use the same Kafka broker.

The broker images are pinned to these digests.

| Image | Digest |
| --- | --- |
| `apache/kafka:3.9.1` | `sha256:4ceccc577f03f51f6af8dbfda55194d0d892f4fa7913ffbded567ce3895622ed` |
| `nats:2.11.6-alpine` | `sha256:7dec3f8f1ff181975dbdfc0d903d2a9724659648294dbc2ebb2fa3a294d573a6` |

Set `KAFKA_PROBE_BROKER` to the local Kafka address as `host:port`.
Set `NATS_PROBE_BROKER` to the local JetStream server URL. The Kafka listener
must advertise the address that the client uses. Use a local or ephemeral
environment since the fixtures create consumer groups and topics.

## Java

Use JDK 21 and the Kafka client JAR from the pinned broker under
`/opt/kafka/libs/kafka-clients-3.9.1.jar`. Set `KAFKA_CLASSPATH` to that JAR
and its SLF4J API dependency.

```sh
cp KafkaProbe.java.fixture KafkaProbe.java
mkdir classes
javac -Xlint:all -Werror -cp "$KAFKA_CLASSPATH" -d classes KafkaProbe.java
java -cp "classes:$KAFKA_CLASSPATH" KafkaProbe "$KAFKA_PROBE_BROKER"
```

## Go

Use Go 1.27.4 and golangci-lint 2.15.0.

```sh
cp go.mod.fixture go.mod
cp go.sum.fixture go.sum
cp delivery_test.go.fixture delivery_test.go
go test -mod=readonly -count=1 -v ./...
go vet -mod=readonly ./...
golangci-lint run --no-config --enable-only=errcheck,govet,staticcheck ./...
```

## Rust

Use Rust and Clippy 1.100.1. The Cargo lockfile pins rdkafka and its
native librdkafka dependency. Its build needs a C compiler and Make.

```sh
mkdir src
cp Cargo.toml.fixture Cargo.toml
cp Cargo.lock.fixture Cargo.lock
cp rust.rs.fixture src/main.rs
cargo clippy --locked -- -D warnings
cargo run --locked
```
