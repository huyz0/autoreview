# Rust predictable temporary file creation

The baseline replays the archived AutoReview CLI at `8fa137b4082abc79f752406b7613080dd7752e59`, SHA-256 `ab993a60d020d51ad5e94547796ec15070b8882eebcf27c730b4087face58335`, against upstream `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. Two static scans, one with all rules and one with explicit `AUTOREVIEW_FIXTURE_RULE_IDS`, found no applicable Rust temp-file findings or coverage issues. The replay stages four original fixtures byte for byte and records 37 secondary and candidate anchors. It took 2.752 seconds, sampled up to 141 tasks, adopted zero children, and measured 41 existing zombies before and after. No fixtures were compiled or run.

| Definition or control | Exact replay result |
| --- | --- |
| `rust/lang/security/temp-dir.yml`, ID `temp-dir` | Raw positive `temp-dir.rs:4` retrieves the directory with a module-level `let`. It has no file-creation sink. Zero Rust native hits. |
| `python/lang/best-practice/hardcoded-tmp-path.yaml` | `python-predictable-shared-temp-file` reported raw line 3 and authored `nearby.py:6`. Raw positive reads at lines 9 and 27 stayed quiet. |
| `python/lang/correctness/tempfile/mktemp.yaml` | Zero raw hits. `python-tempfile-mktemp` reported the bound `tempfile.mktemp()` in `nearby.py:11`. |
| `ocaml/lang/security/tempfile.yaml` | Zero raw hits. `ocaml-temporary-file-reopened-by-name` reported the qualified `Stdlib.open_out` in `nearby.ml:4`. |
| Go comparison and Rust calibration | `go-predictable-shared-temp-file` reported `nearby.go:7` and `rust-wall-clock-elapsed-unwrap` reported `rust_calibration.rs:5`. |

The Rust pin flags the directory lookup itself. The security condition occurs later when code creates a predictable name in a potentially shared location. A scoped `rust-predictable-shared-temp-file` finding would require a stock `PathBuf` derived from `std::env::temp_dir()`, a known direct single-component name, stock `std::fs::OpenOptions`, effective `create(true)` plus write or append access, and an effective `create_new` of false or its default. `create_new(true)` creates atomically, fails for an existing final path, and takes precedence over create and truncate. Read-only creation fails because write or append access is required. Disabling create or write after enabling it changes the final state. A restrictive Unix creation mode applies only when a new file is created. [Rust temp_dir](https://doc.rust-lang.org/std/env/fn.temp_dir.html) [Rust OpenOptions](https://doc.rust-lang.org/std/fs/struct.OpenOptions.html#method.create_new) [Unix OpenOptionsExt](https://doc.rust-lang.org/std/os/unix/fs/trait.OpenOptionsExt.html#tymethod.mode)

The realistic positives exercise a direct chain, split path and options bindings, append access, and a final override that disables exclusive creation. The clean controls exercise atomic creation, direct reads, missing write access, ordinary paths, and project homonyms. The evidence leaves dynamic names or options, nested directory ownership, an escaping builder, conditional rewrites, and platform flags unresolved. `File::create` and `std::fs::write` illustrate nearby creation APIs independently of the proposed builder rule. [Rust File::create](https://doc.rust-lang.org/std/fs/struct.File.html#method.create)

The native candidate is limited to inline builder chains. Its path must be an inline `temp_dir().join("name")` or the initializer of a directly preceding immutable local in the same block. It anchors `.open` and relates the resolved `temp_dir` call. A build and static candidate replay are required for this source change. The split path and builder fixture remains unresolved in this implementation.

Tempfile controls cover anonymous and named allocation, a unique directory, an explicitly private Unix directory, and retaining the original file handle. By default, tempfile files are private and temporary directories can be world-readable depending on platform and umask. A named temporary file reopened through `File::open(file.path())` adds a separate identity concern. `NamedTempFile::reopen()` verifies that a newly opened handle still refers to the same file. These are separate from the predictable nonexclusive creation case. [Tempfile security](https://docs.rs/tempfile/latest/tempfile/#security) [NamedTempFile::reopen](https://docs.rs/tempfile/latest/tempfile/struct.NamedTempFile.html#method.reopen)

```bash
python3 /workspace/audit-runtime/supervise.py --timeout 55 -- \
  python3 docs/semgrep-audit/rust-temp-dir/replay.py \
  /workspace/audit-runtime/verified-clis/express-ai-scala-8fa137b4 \
  /workspace/semgrep-rules --receipt "$RECEIPT"
```

Supply the candidate binary and append `--candidate-sha "$CLI_SHA256"` to assert the three exact native hits and every clean or unresolved control.
