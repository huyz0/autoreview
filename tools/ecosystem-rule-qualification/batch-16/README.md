# Batch 16 qualification

Run these probes in independent build or test jobs. Use the original and
corrected outcomes when preparing [review evidence](../../../docs/ecosystem-contract-evidence.md#operation-contract-facts).

## Spring transaction retries

Use OpenJDK 21.0.13 and Maven 3.9.11. `pom.xml` pins Spring JDBC 6.2.12 and H2
2.3.232. From this fixture directory, create a scratch build and run:

```sh
scratch=$(mktemp -d)
mvn -B -f pom.xml org.apache.maven.plugins:maven-dependency-plugin:3.9.0:build-classpath \
  -Dmdep.outputFile="$scratch/classpath"
cp SpringRetry.java.fixture "$scratch/SpringRetry.java"
classpath=$(cat "$scratch/classpath")
javac -Xlint:all -Werror -cp "$classpath" "$scratch/SpringRetry.java"
java -cp "$scratch:$classpath" SpringRetry
```

Spring's transaction manager reports the final rollback. The probe also
compares bound connection identity and whether the same required write
commits after the transient fault.

## Room migration

The [Android qualification runner](../batch-15/README.md) runs the Room
migration probe. Both paths use a generated version-one database and an
identical Room-validated version-two schema. The passing migration converts
legacy seconds to the millisecond value expected by the current reader.

## Informer tombstones

Use Go 1.27.4 and golangci-lint 2.15.0 with Staticcheck enabled. Copy
`go.mod.fixture`, `go.sum.fixture` and `tombstone_test.go.fixture` to a
scratch directory and strip the `.fixture` suffixes. Run:

```sh
go vet -mod=readonly ./...
golangci-lint run --default=none --enable=staticcheck ./...
go test -mod=readonly -race -v ./...
```

The client-go 0.32.1 queue generates a real tombstone when a known key
disappears from a relist. Both paths receive that same deletion payload.

## Tower readiness across dispatch

Use Rust and Clippy 1.100.1. Copy `Cargo.toml.fixture` and `Cargo.lock.fixture`
to a scratch directory and strip their `.fixture` suffixes. Copy
`tower_readiness.rs.fixture` to `src/lib.rs` in that directory, then run:

```sh
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked -- --nocapture
```

The pinned Tower 0.5.3 `ConcurrencyLimit` rejects the forwarded request on a
clone that lacks the original service's permit. The same forwarding function
succeeds when given the ready instance. The rejection is caught and asserted.
