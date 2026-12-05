# Batch 10 qualification

Use Rust and Clippy 1.100.1 in an independent scratch directory.

```sh
mkdir src
cp "$FIXTURES/Cargo.toml.fixture" Cargo.toml
cp "$FIXTURES/Cargo.lock.fixture" Cargo.lock
for file in "$FIXTURES"/*.rs.fixture; do
  cp "$file" "src/$(basename "$file" .fixture)"
done
cargo clippy --locked -- -D warnings -D clippy::indexing_slicing
cargo run --locked
```

The mapped-file probe uses a temporary read-only mapping and verifies
both the malformed relative range and a valid control. The custom Criterion
measurement counts setup calls inside the timing boundary. The Moka probe
observes retained bytes after Moka completes pending maintenance. The native
callback test double exposes the registration and drain ordering through a
controlled C-ABI callback without dereferencing released memory.
