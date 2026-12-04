# Rust executable path provenance

Run the native replay with a built AutoReview CLI and the pinned Semgrep rules
checkout.

```sh
python3 docs/semgrep-audit/rust-executable-origin/replay.py \
  target/debug/autoreview /path/to/semgrep-rules
```

The replay analyzes the raw upstream fixture files and independent controls in
a static diff. It checks the process launch locations and their links to the
first argument or to the path from `std::env::current_exe`. Displaying the
reported executable path, choosing an independently configured path, or
constructing a process builder without launching it stays quiet.

The upstream positives read the reported path or create the argument iterator.
Native findings require a proved standard-library process launch, so the
mappings remain partial. The detector follows inline values and immediately
preceding immutable bindings. Indirect process construction and other
security-sensitive uses of the paths require additional evidence.

[Exact findings and fixture hashes](candidate.json)
