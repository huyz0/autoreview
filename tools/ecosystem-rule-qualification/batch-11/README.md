# Batch 11 qualification

Run in a scratch directory with Rust and Clippy 1.100.1 and OpenSSL 3.5.7.
The redirect fixture uses two loopback origins and an explicitly named test
marker. The TLS fixture generates disposable local certificates and moves
handshake bytes between a pinned client and server in memory.

```sh
mkdir src
cp "$FIXTURES/Cargo.toml.fixture" Cargo.toml
cp "$FIXTURES/Cargo.lock.fixture" Cargo.lock
for file in "$FIXTURES"/*.rs.fixture; do
  cp "$file" "src/$(basename "$file" .fixture)"
done
sh "$FIXTURES/make-fixture-certificates.sh"
openssl verify -CAfile certs/root.pem -untrusted certs/intermediate.pem certs/leaf.pem
if openssl verify -CAfile certs/root.pem certs/leaf.pem; then
  exit 1
fi
cargo clippy --locked --all-features -- -D warnings
cargo tree --locked -e features -i autoreview-rust-transport-probe --no-default-features
cargo tree --locked -e features -i autoreview-rust-transport-probe --no-default-features -F partner-trust
cargo run --locked --no-default-features
cargo run --locked --no-default-features -F partner-trust
```

The Cargo feature comparison and the adapter handshake supply separate
observations. The standard verifier checks the PEM inputs. The runtime probe
compares the chain provided to the pinned listener.
