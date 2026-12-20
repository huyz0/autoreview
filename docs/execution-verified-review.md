# Execution-verified review

`autoreview diff --execute repro` backs model findings with code that ran.
For each finding the correctness specialist reports (whatever category the
model gives it) at medium severity
or above, autoreview asks the model for the smallest test that fails because
of the finding, runs it, and attaches what happened to the finding. The
tests are throwaway: they run in scratch checkouts and are never written to
your working tree.

Design and prior art: [execution-verified review design doc](https://claude.ai/artifact/PU1FZUfKq41Z2pE4ceP99V).

## What happens per finding

1. The writer model (the `standard` model) reads the code and returns a
   test file, a test name and whether to create a new file or append to an
   existing one (Rust `#[cfg(test)]` modules).
2. autoreview places the test in a scratch checkout of the head commit and
   runs it with the language's test command. A build error or a name that
   matched no test goes back to the model, up to `repairRounds` times.
3. A test that fails is run again until `flakeRuns` runs have all failed,
   then run once on a scratch checkout of the merge base.
4. The judge model (the `cheap` model) decides whether the failure shows the
   finding's bug or something else.

| Result | What it means | Effect on the finding |
|---|---|---|
| `reproduced` | Failed on every head run and the judge agreed | Confidence raised to 0.95, `reproduced` tag, test and failure in `meta.reproduction` |
| `not_reproduced` | Passed on head, or failed for another reason | Unchanged; the reason is in `meta.reproduction` |
| `inconclusive` | Not testable, never built, flaky, timed out, or the model call failed | Unchanged |

Execution never removes a finding. A test that does not reproduce a finding
may simply have tested the wrong path.

## Safety

A test run executes code from the reviewed change, build scripts included.

- Off unless `--execute` is passed.
- Tests run under `bwrap` (read-only filesystem except the scratch
  checkouts and build caches, no network, own PID namespace) or, failing
  that, `unshare -rn` (no network only). With neither, autoreview refuses
  unless you also pass `--execute-untrusted`. `autoreview doctor` shows
  which sandbox works on this machine.
- The model supplies only a test path and name. Both must be plain relative
  paths and identifiers, so they can't add shell commands.
- The `execution` settings come from your own
  `<config dir>/autoreview/config.yaml` (`~/.config` on Linux), else the
  merge base's `.autoreview/config.yaml`, else the defaults. The reviewed
  commit's config can't change what runs.
- Do not enable it in CI for pull requests from forks unless that job
  already runs the PR's tests.

## Settings

```yaml
execution:
  maxTargets: 5        # findings tested per review
  runTimeoutSec: 120   # per test run, build included
  flakeRuns: 3         # head runs that must all fail
  repairRounds: 3      # rounds to fix a test that does not build
  network: false
  commands:            # replaces the built-in command for a language
    rust: "cargo test --offline --quiet {name}"
    go: "go test {dir} -count=1 -run '^{name}$'"
    python: "python -m pytest -q -p no:cacheprovider {file}::{name}"
    typescript: "npx --no-install vitest run {file} -t '{name}'"
    java: "mvn -q -o test -Dtest={name}"   # Java and Kotlin have no default
```

Placeholders: `{file}` and `{dir}` are relative to the directory the
command runs in, which is the nearest directory above the test file holding
the language's manifest (`Cargo.toml`, `go.mod`, `package.json`,
`pyproject.toml`, `pom.xml`, ...). `{name}` is the test name, `{stem}` the
file name without its extension. JavaScript and TypeScript use Jest instead
of Vitest when `package.json` names Jest but not Vitest.

Build caches (`CARGO_TARGET_DIR`, `GOCACHE`, npm, `XDG_CACHE_HOME`) are
shared between the two checkouts for the run and deleted afterwards. With no
network, dependencies must already be in the local caches (`cargo fetch`,
`go mod download`, `npm ci` beforehand), or set `network: true` in your own
config.

## Cost

Each tested finding costs one to `1 + repairRounds` writer calls, one judge
call, and up to `flakeRuns + 1` test runs. The stage appears as `execution`
in the report's per-stage costs and has its own time budget, so a slow
specialist pass does not leave it without time.
