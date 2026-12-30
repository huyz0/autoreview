# Execution-verified review

`autoreview diff --execute repro,probe` backs review with code that ran.
`repro` checks findings the review already made; `probe` looks for bugs the
review missed. `qedo` adds a fallback to `probe` for code where the order of
calls matters.

`--execute repro` backs model findings with code that ran.
For each finding the correctness specialist reports (whatever category the
model gives it, except `performance`) at `minSeverity` (default medium)
or above, autoreview asks the model for the smallest test that fails because
of the finding, runs it, and attaches what happened to the finding. The
tests are throwaway: they run in scratch checkouts and are never written to
your working tree. A finding about wasted CPU or memory gets no test: a small
one would pass, and a full one would use up the same resources.

A scratch checkout holds the files of its commit. It also has the submodules
that you have, each at the commit that the reviewed commit names. One that you
haven't fetched, or not with all files of that commit, is an empty directory
there, and autoreview prints a note. Tests before and after the change then get
only the submodules that both have. Nothing is downloaded for submodules, also
not from Git LFS. The reviewed code itself doesn't include submodules. The
build and the existing tests of a fix run without submodules first, whose own
tests often need what isn't installed. They run with submodules if that shows
nothing, for example because the tests fail without the fix too.

Design and prior art: [execution-verified review design doc](https://claude.ai/artifact/PU1FZUfKq41Z2pE4ceP99V).

## Before the first test

autoreview first checks each project that has a finding to test, or a changed file
to probe. If no test can run there, the findings are `inconclusive` with the
reason, and no model is asked for a test. If that is so for every changed file,
there are no probes either:

| Language | Check | No test can run if |
|---|---|---|
| Rust | `cargo test --no-run` | `cargo` isn't installed, or the package doesn't build with its tests, also not at the second try |
| Go | builds one package of the module and its tests | `go` isn't installed |
| Java, Kotlin | none | neither has a command in `execution.commands` |

A build that is stopped for what it uses, or killed, is tried once more. If that
happens again, tests may still run.

The builds are there for the tests that follow, except for Go tests with
`-race`. Together they get `setupTimeoutSec`, or `runTimeoutSec` if that is
longer. A build that takes longer doesn't rule out tests, which go on from what is
built. If they time out, raise `setupTimeoutSec`.

These aren't checked:

- A language with a command of your own in `execution.commands`. If its first
  build is slow, raise `runTimeoutSec`.
- A Rust file outside a package.
- Python and JavaScript, because the answer depends on the directory of the test,
  which the model chooses. If pytest or the JavaScript test runner is missing
  there, the first test shows it.

If a Python test doesn't load, two small files in the same directory show
whether pytest itself starts there. If it stops at both for a clear reason, and
also in every directory above, no test can run: `conftest.py` imports a package
that is missing, or pytest stops at a setting. Then the model isn't asked to
repair the test, and the finding or probe is `inconclusive` with pytest's
reason. For probes, the report's coverage names the directory
(`probes_missing`), and says if pytest starts there before the change. If a test
may run in a directory above, or in another Python project of the repository,
the model is told to put it elsewhere. Without pytest for the first directory,
the others aren't tried.

## What happens per finding

1. The writer model (the `standard` model) reads the code and returns a
   test file, a test name and whether to create a new file or append to an
   existing one (Rust `#[cfg(test)]` modules, or a test file of a
   crate where Cargo builds only the test files that Cargo.toml lists).
2. autoreview places the test in a scratch checkout of the head commit and
   runs it with the language's test command. A build error, a name that
   matched no test, or a skipped test goes back to the model, up to
   `repairRounds` times. For Go, and for Python if pytest counts no passed
   test, a test that passes is run once more with options that tell whether
   it was skipped. A Go test whose subtests all skip counts as skipped, a
   Python one as passed, as pytest does. Where the output doesn't tell, for
   example because it is very long, the test counts as passed.
3. A test that fails is run again until `flakeRuns` runs have all failed,
   then run on a scratch checkout of the merge base, where it must pass as
   often. One that passes there only sometimes is flaky, as it would turn
   down a correct fix. A test that also fails there trips on something else
   (usually its setup), so it goes back to the model too. A first base run
   that times out is tried once more, for Rust and Go after a build with the
   limit named above; a second timeout, or one of a later run, is
   inconclusive. A test that can't run there, because it needs code the
   change added or skips itself, goes to the judge without that check.
4. The judge model (the `cheap` model) decides whether the failure shows the
   finding's bug or something else, and whether the test runs the code at
   the finding's location. A test that shows the same bug in similar code
   elsewhere (another file, another implementation of the interface) does
   not reproduce the finding.

| Result | What it means | Effect on the finding |
|---|---|---|
| `reproduced` | Failed on every head run and the judge agreed | Confidence raised to 0.95, `reproduced` tag, test and failure in `meta.reproduction` |
| `not_reproduced` | Passed on head, failed for another reason, or ran other code than the finding's | Unchanged; the reason is in `meta.reproduction` |
| `inconclusive` | Not testable, never built, flaky, timed out, used too much, the test program is not installed, or the model call failed | Unchanged |

`meta.reproduction.retries` lists why each earlier attempt was sent back,
in order: `no_answer` (no JSON block), `no_command` (no test command for
that file and name), `not_placed`, `no_test_matched`, `build_error`,
`fails_on_base` or, only for probes, `hangs_on_head` or `stopped_on_head`
(for what it used).

Execution never removes a finding. A test that does not reproduce a finding
may simply have tested the wrong path.

## Probe tests (`--execute probe`)

On reviews whose triage tier is in `probeTiers` (default: `deep`), the
writer model reads the change and the commit messages since the merge base,
states the change's intent, names up to `maxTargets` ways the changed code
could be wrong, and writes one test per risk that asserts the intended
behavior. This is the "intent-aware" mode of Meta's just-in-time catching
tests ([arXiv 2601.22832](https://arxiv.org/pdf/2601.22832)).

A probe becomes a finding only when all of these hold:

1. It builds (after up to `repairRounds` repair rounds) and fails on head on
   every one of `flakeRuns` runs.
2. It passes on the merge base on every one of `flakeRuns` runs. A probe
   that can't run on base, because it needs code the change added or skips itself, goes to
   the judge without that check. A probe that times out there twice, or on a
   repeat run, is inconclusive. One that fails there shows nothing yet, often
   because its own setup or expectation is wrong. The writer gets both outputs
   and may correct it once, and its title with it, after all probes have run.
   The new version has to meet all of these again, and has to run on base.
   So does the second version of a probe that doesn't finish on head but passes
   on base, as it takes too long or uses too much memory, disk or processes: the
   writer is asked for one that limits its own wait, or what it lets happen, and
   then fails, as a test that is stopped from outside can't say what is wrong. If
   only signal 9 ended it, for a reason that isn't known, no other is asked for.
3. The judge model agrees the failure is a bug in the change, not a
   deliberate change of behavior or a wrong expectation. It gets the commit
   messages and the diff. Of a large diff it gets the part around the
   probe's line, then changed tests, then other files, small ones first and
   as much as fits. Of a test that is too large it gets the hunks that
   take lines away. That the change removes the code behind a behavior is
   not taken as a sign that the author meant to end the behavior. A probe
   that couldn't run on base and failed before it got to what it checks,
   for example because there is no network, is no bug. If the probe was
   corrected, the judge also gets its first version, to see whether the new
   one was only fitted to the old code, or whether the first one didn't
   finish only because of the test's own fake server, or a longer wait or more
   memory that is meant.

Probe findings come from tool `autoreview-execution` (aspect `probe`),
category `correctness`, confidence 0.9, severity from the judge but never
above `high`, with the tags `probe-test` and `reproduced` and the test in
`meta.reproduction`. They are placed and filtered like specialist findings,
so `--changed-lines` applies. Meta saw about 6% of such tests catch
something; most probes pass, which costs a test run or two and nothing else.

An answer that can't be read is asked for once more, and so are single probes
that lack something, such as their code. The report's coverage says so
(`probes_missing`) if no Python test can run in a directory, if the model gives
no answer, if its answer or some of its probes can't be read, if the review's
time runs out, or if a call of the model fails or the test hangs or is killed on base, so
that it stays open whether a probe shows a bug. Otherwise a probe that never
builds or runs, or doesn't finish on the change without a better second version, is
only printed as inconclusive. A probe that fails on base too says nothing about the
change, so it isn't reported as missing if there is no time left to correct it
or the correction fails or doesn't run. A repair can move a test to another
file, if the test runner doesn't pick up the first one.

A probe without a location still runs; the writer is asked for the line only if
the probe fails on the change and not on base.

## A Qedo model as a fallback (`--execute qedo`)

Some bugs show only after a certain order of calls: a pool that hands out a
connection twice, but only if it was closed between two other calls. A few
tests rarely have that order. `--execute qedo` turns on the probes, and for
the changes where they may not be enough, it lets the model write a small
[Qedo](https://github.com/huyz0/qedo) model of the changed unit. The model says
what each call has to do. autoreview makes thousands of calls in many orders
from it and runs them on the code before and after the change.

It is a fallback, as a model costs several times as much as the probes:

- The writer of the probes decides on it in the same answer, so other changes
  cost no extra model call. Before it plans the tests, it describes what the
  changed unit keeps from call to call. A model fits only if the change treats
  that otherwise, the unit had the same calls before, at least two calls change
  it, and something could go wrong after some order of calls.
- The model is written only if no probe and no test for a finding caught a bug.

An order of calls is looked at if the code before the change does what the
model says and the changed code doesn't, or if the two versions differ in
another way. autoreview cuts it down to the few calls that matter, and the
writer says whether it is a bug. It can dismiss a difference as meant only with
a quote from the commit messages or a documentation file, which autoreview looks
up. A quote from code or a comment, or the view that no caller may make these
calls, goes to the judge as an opinion. What is left becomes a plain test with
only these calls, which needs no Qedo and must meet all that a probe must: it
fails on head, passes on the merge base, and the judge agrees. The finding is
like that of a probe, and its message has the calls and the model.

The result is `passed` only if most orders of calls ran on both versions and
none showed a difference. The report's coverage says what stayed open:

- The changed code hung or ended the test early.
- Most orders of calls stopped early at a difference that is no bug. What comes
  after it wasn't compared.
- A difference doesn't show in a test of only its calls. The changed code may
  share something between objects that it didn't share before.
- There were too many differences, or the time or the budget (`--max-usd`) ran
  out before all were looked at.

In a measurement in December 2026, probes found 28 of 46 known bugs and models
another 6. For 23 of 80 ordinary changes a model was written, and 3 of these found
something that the probes had missed. A change with a model cost about $0.40
instead of $0.08 and took two minutes longer.

It needs:

- `qedo` on the PATH. Without it, the report's coverage says so
  (`tool_unavailable`), and the probes run as usual.
- A change in Go, JavaScript, Python, Rust or TypeScript.
- Calls that a test can make in one thread. Races between threads, networks and
  real time are left out.

It doesn't depend on the coding agent you use. The writer has to read the code
around the change, which the backends `claude-code` and `pi` let it do. With
`local-llm` and `openai-compatible` it sees only the diff, so expect little.
It was measured only with `claude-code`.

## Keeping a test (`apply --keep-test`)

The generated tests are thrown away after the review. To keep one as a
regression test, pass the finding's id:

```bash
autoreview apply f-4ef61ae0720e6748 --keep-test
```

This writes the test from `meta.reproduction`, or the one that `autoreview fix`
wrote for the finding, into the working tree, in
the file and mode the review used (a new file, or appended to an existing
one), and prints the command that runs it. It refuses a test that did not
reproduce, a new file that already exists, and paths through symbolic
links. The test fails on the reviewed code until the finding is fixed.

## Checking a fix (`apply --check`)

A suggested patch that applies cleanly is not proven to be correct.
`apply --check` runs it before writing it:

```bash
autoreview apply f-4ef61ae0720e6748 --check
```

The patch goes into a scratch checkout of the reviewed head, and these
checks run in order, stopping at the first failure:

1. **applies**: `git apply` accepts the patch and every changed file still
   parses. If autoreview's parser already rejected a file before the patch,
   the patch may not add a syntax error, nor leave one on a line it edits.
   Compilers accept more than the parser knows, so the other errors don't
   count, but then only a passed build or reproduced test can make the fix
   `verified`. A build that leaves the file out, for example for another
   system, shows nothing about it.
2. **finding gone**: autoreview's static review runs again on the patched
   commit. The finding's rule must not fire within 3 lines of where it
   did, and no finding that the original report didn't have may sit on
   a line the patch wrote. A model finding has no rule to re-run, so only
   the second part applies to it.
3. **builds**: each touched project's compile check passes (`cargo check
   --all-targets`, `go build` + `go vet` on the package, `python -m
   compileall`, `tsc --noEmit`). The project of the finding's file counts as
   touched. The check is skipped if some of the patched code has no compile
   check, such as JavaScript. If a check fails without the
   fix too, it is skipped, and an error that the fix adds there goes unnoticed
   unless a test meets it. This doesn't excuse a package that the fix adds.
4. **repro test**: for a finding that a test of `--execute repro` or
   `autoreview fix` reproduced, that test now passes `flakeRuns` times. The
   first build of the tests may take `setupTimeoutSec`.
5. **existing tests**: each touched package's tests pass (`cargo test` for
   the crate, `go test` for the package, pytest, or Vitest/Jest on the
   directory). If they also fail without the fix, they are skipped, not
   held against it.

The result is a label:

| Label | Meaning |
| --- | --- |
| `verified` | Checks 1 and 2 passed, at least one test run passed, and nothing failed. A model's patch also needs check 4 to pass, and may do nothing but edit the finding's file, as a change of another file, such as a helper of the tests or their settings, could make the test pass. That file must hold program code, and not be named like a test |
| `builds` | Checks 1 to 3 passed, but no test run shows that the bug is gone. A model's patch that does more than edit the finding's file is never more than this |
| `unchecked` | Nothing failed, but the checks that ran don't show that the fix works. The others were skipped (no command for the language, a timeout, or it fails without the fix too) |
| `rejected` | A check failed. The patch is not applied |

Builds and tests run in the same sandbox as `--execute`, with the same
settings. `--sandbox none` and `--untrusted` work like `--execute-sandbox
none` and `--execute-untrusted`. Check 2 runs autoreview's static analyzers
on the patched code outside the sandbox, as a normal `autoreview diff`
would.

A patch that shows a credential which the review found in a changed file is
left out of the report, so it can't be applied from there.

A model can get line numbers wrong. If the lines that a reviewer's patch of
one file replaces are in it more than once, `apply` says so after applying it,
and you should look which place changed.

## Asking for a fix (`autoreview fix`)

`autoreview fix <id>` asks the configured model for a fix and runs the
checks above on it:

```bash
autoreview fix f-4ef61ae0720e6748          # write the patch beside the report
autoreview fix f-4ef61ae0720e6748 --apply  # and apply it when no check failed
```

If no test has shown the finding yet, `fix` first writes one, as `--execute
repro` does, but for a finding of any reviewer and any severity except
info. A fix can then come out `verified`, not only `builds`. If the
test doesn't reproduce the finding, `fix` says so and goes on without it. It
writes none for a finding of a tool, as check 2 shows whether its rule still
fires, nor for one that the review's own test did not reproduce, nor if the
code before the change can't be checked out or no test can run there.

A test that reproduced the finding is saved as `fixes/<id>.test.json` in
the report's run directory. `apply --check`, `apply --keep-test` and
the next `fix` use it. A test can ask for the wrong thing and then turns every
right fix down. `--no-test` writes none and doesn't use a saved one, which also
saves about two model calls. For `apply --check`, delete the file.

The fixer reads the code with the same read-only tools as the test writer
and answers with exact replacements. It isn't shown the test that
reproduced the finding, so it can't write code that only satisfies that
test. (If that test fails with a fix, its output is sent back, and can quote
it.) It may change the finding's file and at most 3 others: code in the same
language that the reviewed change edited (nothing generated or vendored), and
one other committed file in the finding's directory. It may change no test
file; other edits are sent back. A fix that changes another file than the
finding's stops at `builds`. A finding in a test file gets no fix.
When a check fails, the fix and the check's output go back to the model for
another try, up to `execution.fix.fixRounds` more times (default 2). Each
turned-down try is printed with the check it failed. A patch that the finding
already carries and that failed a check before is shown at the first try.
Of a large diff, the model gets the part about the finding and as much of the
other files as fits.

A model's fix, whether the fixer or the reviewer wrote it, is labelled
`verified` only when the reproduced test passes.
Without one, passing tests show that nothing else broke, not that the bug
is gone, so the fix stops at `builds`, or at `unchecked` if the compile
check was skipped.

The patch and its checks are saved as `fixes/<id>.patch` and
`fixes/<id>.json` in the report's run directory. The report itself doesn't
change, but `autoreview apply <id>` applies this fix, without asking the model
again, unless a check failed or the report has a patch about which more was
shown, such as `verified` against `builds`. A later `autoreview fix` replaces
both files if it comes to a patch, also to a rejected one. The command exits 1 when there is
no fix or every try was rejected.

## Fixing during a review (`--execute fix`)

`--execute fix` (alone or with `repro`/`probe`) runs the checks during
`autoreview diff`:

```bash
autoreview diff --base origin/main --execute repro,fix
```

- Every tool patch (clippy, golangci-lint, an ast-grep rule's `fix:`) goes
  through the checks as it is. One that comes out `verified` is marked
  `safe-autofix`.
- Then come the bugs that a test showed (`repro`, or a probe that caught
  one), and after them other correctness findings a test did not rule out.
  If the reviewer suggested a patch, that is checked first. The fixer writes
  one if there is none, if a check failed, or if the reviewer's patch isn't
  shown to fix a bug that a test showed. Only the lines of that patch count,
  not its line numbers: autoreview finds the lines it replaces in the
  finding's file and writes the patch anew. If they are not there exactly
  once, or if the patch does more than edit that file, it is not run, and the
  fixer writes another. A fixer patch
  that no check failed becomes the finding's suggestion. If the fixer has
  none, the reviewer's stays, with what its own checks showed.
- A test for a finding and a probe often show the same bug. So before the
  fixer is asked about a bug that a test showed, the fixes accepted so far
  in the same file are tried on it, those by the reviewer first. If one comes
  out `verified`, both findings get it. If a bug has no `verified` fix
  at the end, the others in the file are tried on it too. A finding whose own patch
  is `verified` keeps that. Of duplicates by models, the
  report keeps the one with a `verified` fix, else one that a test
  reproduced, else the most confident. One with a test takes over the
  severity of the one it replaces, if that is worse.
- At most `execution.fix.maxFixes` (default 3) tool patches are checked, and
  the fixer is asked about at most as many findings. It also stops at
  `--max-usd`. Checking the reviewer's patches and trying a fix on another
  finding cost no model call and don't count, but they only come
  before the fixer in the first half of the time. After that the
  findings are taken in order, with a patch or without: reproduced ones, then
  the others, each time the worst first.

Every checked finding gets `meta.fixVerification` in report.json (label,
checks and rounds), a "fix …" line in the terminal and a **Checked fix**
line in report.md. SARIF carries `fixes` only for `verified` fixes, so code
scanning never offers a fix that only built.

## Limits of a run

Reviewed code, or a test for it, can use up a computer. So autoreview watches every
build and test that it runs, in every sandbox, and stops it with all processes it
started when

- it takes longer than `runTimeoutSec`,
- its processes use more than `limits.memoryMb` together: by default three
  quarters of the memory that the computer or the container has,
- it has more than `limits.processes` processes (2048), or on macOS, no more programs
  can be started,
- little memory is left on the computer or in the container, whatever uses it:
  less than a tenth, or 2 GB if that is less. Swap doesn't count as memory. If there
  was little when the run started, half of that has to stay free,
- little space is left on the disk that it writes to, by the same rule.

If the disk stays that full after the run, or the memory while `/tmp` is in memory,
autoreview deletes what earlier runs wrote until there is room: with bubblewrap the
copies of the checkouts that they ran in, and then its build caches. With the other
sandboxes, files that a test left elsewhere stay, and later runs are stopped as well
until there is room.

A run that is stopped shows nothing. Neither does one that the system killed, or
that failed while memory or disk ran out. The finding or probe is `inconclusive`,
and says why, unless a second version of the probe shows more. A fix is turned down
if a build or test goes over `limits` only with the fix. The test that reproduced the
finding has shown before that it runs without it.

Linux counts what it kills for lack of memory. A kill for another reason, or on
macOS, is only seen if the command itself ends with it. `go test`, for example, ends
like after a failed test if the program with the test was killed.

So that you can go on working meanwhile, builds and tests run with a low priority
(`nice` 10). How much that helps depends on how the system shares the processors
between groups of programs: it can give the run as much as all of your terminal, or
as your desktop. On Linux they also leave one processor free if there are at least eight,
and if memory runs out, the system usually kills them before your programs.

Of long output, autoreview keeps only the start and the end in its own memory.

How much is left of the memory is only known on Linux. On macOS the other limits
hold, and on Windows only the time. With the sandboxes `none` and `unshare`, processes
that a run left behind are stopped when it ends. On macOS one isn't found that was
started in a new session by another, which ended within a second.

This is for code that uses too much by mistake. Without bubblewrap, code that means to
get around it can, for example by starting itself again and again.

Clippy and golangci-lint build the reviewed code too, and Clippy runs its build
scripts and macros, in every review and not only with `--execute`. The same limits
hold for each run of them, with these differences:

- they get `linterTimeoutSec`,
- `limits.memoryMb` has no default for them, and half as much memory and disk has to
  stay free, as the build of a large project can need most of a small computer,
- without a sandbox, what they leave running goes on, such as the server of a compiler
  cache, unless they are stopped,
- the disks with the checkout, the home directory, and the target and cache directories
  that environment variables name (such as `CARGO_TARGET_DIR`, `GOCACHE` and
  `XDG_CACHE_HOME`) are watched, but not one that only a settings file names,
- on macOS, a process that a build script starts through another one, which ends within
  a second or two, isn't found. It is neither counted nor stopped.

The report's coverage says if one was stopped (`tool_failed`). What Clippy had found by
then is reported. golangci-lint runs with normal priority and without a sandbox. So does
Clippy only where it can't have one: see below.

A test that gets an error from its own runtime for want of memory, such as
Node's heap limit or Python's `MemoryError`, has failed as any other. So has one
that fills the `/tmp` of `bwrap`, which can hold half of the memory.

### Clippy's sandbox

Where `bwrap` works, Clippy builds the change and the code before it in the sandbox
that tests get, in a copy of the checkout: a build script or macro can't read your
home directory, change files that stay, or reach the network. It gets only the
environment variables that tests get. What "Safety" says about `bwrap` holds for it
too, with `passEnv`, `readablePaths` and `network`.

Before, and outside the sandbox, autoreview installs what the project's
`rust-toolchain` file names and Clippy for it, if that is missing, and runs
`cargo fetch` for the packages. Neither runs code of the change. Two things to know:

- Cargo takes packages from the addresses that the project names, with your
  credentials, as when you build it yourself. An address can also be that of a git
  repository on your disk. What it downloads, such as a private package or a git
  submodule, can be read by the build, and what a failing build prints is in the
  report. The build can read the history of the repository too.
- Of the project's own `.cargo/config.toml` only the addresses of registries and
  sources, the credential providers that are part of Cargo, `net.git-fetch-with-cli`,
  `resolver.incompatible-rust-versions` and `unstable` count for the download, so a
  `patch` or `resolver.lockfile-path` there doesn't. A file that
  it or your own settings `include` doesn't count either: name mirrors and registries in
  the settings file itself.

A build that needs more than the sandbox gives fails, such as one that asks a database
or downloads something. The report's coverage then says so (`tool_failed`) with the
first error. That is not reported as a finding when it can be the sandbox's fault: when
a macro such as `env!`, `include!` or `sqlx::query!` can have raised it. What the
compiler says besides of that package isn't either, as it can follow from it. Some
mistakes of the code itself, such as a stray backslash, look the same and are only in
the coverage. Other compiler errors and all that Clippy finds are reported. For such a
project, name what is missing in `passEnv` or `readablePaths`, or set
`linterSandbox: none`. autoreview never tries again without the sandbox by itself.

`CARGO_HOME` and `RUSTUP_HOME` can name other directories than usual. In a directory
that is hidden, below your home directory or `/tmp`, Clippy's sandbox shows the
programs, packages and toolchains, but no credentials. If the directory is reached
through a link, name it in `readablePaths`. Inside a git repository other than your
home directory a change could bring programs there, so Clippy doesn't run and the
coverage says why. The toolchain that another manager, such as asdf, chooses for the
project is shown too. If the settings of mise or asdf in the project have more than
versions, such as commands or variables, they could run something outside the sandbox,
so they don't count. Then a `rust-toolchain` file says which toolchain is used, or else
it is your default one.

The build doesn't use your own target directory or a compiler cache, so with a shared
`CARGO_TARGET_DIR` a review takes longer than without the sandbox.

Where `bwrap` doesn't work, as on macOS and in many containers, Clippy runs without a
sandbox and the review says so. `sandbox` and `--execute-sandbox` are only for tests.

golangci-lint has no sandbox. It runs no code of the project, except for a plugin that
the project's `.golangci.yml` names. That file can also have it write other files, or
quote private ones in its messages. So golangci-lint gets a copy with only the settings
that decide which problems are reported. Outputs, `issues.fix`, `issues.new-from-patch`
and `run.modules-download-mode: mod` are left out. golangci-lint isn't run, and the
coverage says why, if:

- the settings load a plugin (`custom` without `type: module`) or can't be read
- they name a file for `goheader` or `gocritic` that may be outside the project
- `go.mod`, `go.sum`, `go.work` or `go.work.sum` is a link that leads out of the project

`linterSandbox: none` uses the settings as they are and checks none of this.

## Safety

A test run executes code from the reviewed change, build scripts included.

- Off unless `--execute` is passed.
- Tests run under `bwrap` (read-only filesystem except a copy of the
  checkout and the build caches, the home directory hidden except toolchain
  caches such as `~/.cargo/registry`, `~/go/pkg/mod` and `~/.m2/repository`,
  and a Node with npm that is on the `PATH` and has a directory of its own,
  no network, own PID namespace) or, failing
  that, `unshare` (no network, and processes of its own where the system allows
  that: then a test can't see or end yours). With neither, autoreview refuses
  unless you also pass `--execute-untrusted`. `autoreview doctor` shows
  which sandbox works on this machine.
- `unshare` leaves your files open to a test. One that starts a server with a lock
  in `/tmp`, such as an X server with a fixed display number, can also take over the
  lock of yours, as it doesn't see that yours is running. With `network: true`,
  `unshare` isn't used, and a test runs as with `none`.
- autoreview runs git and restores files in the scratch checkouts, outside
  the sandbox. So under `bwrap` tests run in a copy of the checkout, and
  nothing they write reaches the checkout itself. Before each run, what
  changed in the checkout is copied again; what earlier builds and tests
  wrote stays. Between fixes the copy is reset to the reviewed commit, like
  the checkout, and only ignored files stay. JavaScript and TypeScript tests
  that get the installed packages start with a new copy instead. `unshare` and
  `none` don't isolate the file system, so there tests run in the checkout
  itself.
- Under `bwrap` a test has no capabilities, even when autoreview runs as
  root, so one that needs `chown` or `mount` fails.
- Tests don't get your environment. With every sandbox setting, `none`
  included, a test is given only the variables build tools need, such as `PATH`,
  `HOME`, `CARGO_HOME`, `GOPATH`, `GOFLAGS` and `VIRTUAL_ENV`. Tokens and
  proxy or package index URLs are withheld, except `CARGO_REGISTRIES_<NAME>_INDEX`
  if it doesn't seem to hold a password or token. Name any other variable a test
  needs in `passEnv`. In the output autoreview keeps, its value is replaced
  with `[NAME]`, and so is any part of 8 characters or more, because test
  runners shorten and split long values. Values shorter than 6 characters
  stay, and a test that encodes the value or prints it as bytes can still
  show it, so pass only test credentials.
- Without a network, Rust is compiled without the `rustc-wrapper` that Cargo's
  settings name, because one such as sccache can't reach its server there. Name
  `RUSTC_WRAPPER` in `passEnv` to keep it.
- `bwrap` hides `~/.cargo/config.toml` too, as it can hold tokens. A build gets only
  what says where packages come from: `source`, and the `index` of each entry in
  `registries`. An address that seems to hold a password or token is left out,
  and then all of `source` if something there names it.
  Directories with packages that `source` names are readable. With `network: true`
  a build gets none of these settings.
- `bwrap` also hides `/run`, where services such as Docker and the desktop
  session keep their sockets. If tests need one, such as a local
  PostgreSQL's in `/run/postgresql`, add its directory to `readablePaths`.
  The same goes for a toolchain on a drive below `/run/media`.
- When the review itself already runs inside a sandbox or a throwaway
  container (a CI job, a cloud agent), nesting one adds nothing: set
  `sandbox: none` in the settings or pass `--execute-sandbox none`, and
  tests run directly, with the container's network and filesystem. A test
  can then read whatever autoreview's user can: files with tokens and, on
  Linux, autoreview's own environment through `/proc`.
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
  maxTargets: 5        # findings tested, and probes written, per review
  minSeverity: medium  # lowest severity of a correctness finding that gets a test (low, medium, high)
  probeTiers: [deep]   # triage tiers that get probe tests
  runTimeoutSec: 120   # per test run, build included
  setupTimeoutSec: 900 # for the builds before the first test (Rust and Go)
  linterSandbox: auto  # none: run Clippy without a sandbox, for a build that needs more than it gives
  linterTimeoutSec: 1800 # per run of Clippy or golangci-lint, in every review; 0: no limit
  flakeRuns: 3         # head runs that must all fail, and base runs that must all pass
  repairRounds: 3      # rounds to fix a test that does not build
  network: false
  readablePaths: []    # more paths below the home directory or /run tests may read, e.g. ~/.config/pip
  passEnv: []          # more environment variables tests get, e.g. DATABASE_URL
  limits:
    memoryMb: 8192     # for all processes of a run; 0: no limit; default: 3/4 of the memory
    processes: 2048    # 0: no limit
  sandbox: auto        # none: run tests directly (the review is already sandboxed)
  commands:            # replaces the built-in command for a language
    rust: "cargo test --offline --quiet {name}"
    go: "go test {dir} -count=1{race} -run '^{name}$'"
    python: "python -m pytest -q -p no:cacheprovider {file}::{name}"
    typescript: "npx --no-install vitest run {file} -t '{name}'"
    java: "mvn -q -o test -Dtest={name}"   # Java and Kotlin have no default
  fix:                 # apply --check
    testScope: package # package: run the touched packages' tests; none: skip
    buildCommands:     # replaces the built-in compile check for a language
      go: "go vet {dir}"
    testCommands:      # replaces the built-in package tests for a language
      python: "python -m pytest -q -p no:cacheprovider tests"
```

A command must run the test every time, or a flaky test goes unnoticed. Some
tools skip one that passed before: Go needs `-count=1`, Gradle `--rerun`.
With a command of your own for Go or Python, a test that skips itself counts
as passed.

Placeholders: `{file}` and `{dir}` are relative to the directory the
command runs in, which is the nearest directory above the test file holding
the language's manifest (`Cargo.toml`, `go.mod`, `package.json`,
`pyproject.toml`, `pom.xml`, ...). `{name}` is the test name, `{stem}` the
file name without its extension. `{race}` becomes ` -race` when the writer
says the finding is a Go data race (the race detector needs cgo and a C
compiler) and is empty otherwise; a race test whose command has no `{race}`
is reported inconclusive rather than not reproduced. JavaScript and
TypeScript use Jest instead of Vitest when `package.json` names Jest but not
Vitest. If it names neither, a `jest.config` or `vitest.config` file next to it
decides, and then the next directory above. Jest runs in the directory that
decided. If Vitest finds no file for a single test, and only a directory above
has its settings, it runs once more from there.

Under `bwrap`, JavaScript and TypeScript tests use the npm packages installed
in your repository, so install them before the review. The packages of your own
workspace come from the checkout, so tests run the reviewed code and not your
working tree. This works with npm, pnpm, Yarn and Bun, but not with Yarn's
Plug'n'Play or Rush. Things to know:

- With `unshare` and `none`, tests find no installed packages: nothing there
  would stop a test, or a `pnpm install`, from changing the ones in your
  repository. Install `bwrap`, or set a command and `network: true` as in the
  next point.
- If you set your own command for one of these languages and `network: true`,
  it has to install the packages itself in every sandbox, as in
  `npm ci && npx vitest run {file}`. Set both also if it makes a
  `node_modules` in another way: it can't replace the installed packages.
- Only packages inside the repository count. A git worktree needs its own
  install: a `node_modules` that is a link, or one in a directory above, is
  not used. Nor is one with a file that is in git.
- A workspace package whose entry point is a build output outside git, such as
  `dist/index.js`, can't be imported from a checkout, because it isn't built
  there.
- Each installed package is read-only, at its place in the checkout. More than
  2500 of them, not counting those in pnpm's or Bun's store, are too many. The
  report notes this as `packages_unavailable`.
- pnpm can install a copy of a workspace package (`injectWorkspacePackages`).
  Tests then use that copy. The report notes this as `injected_packages`.
  Yarn 1 and Bun copy `file:` dependencies in the same way, without a note.
- pnpm's `virtualStoreDir` has to be in `node_modules`. With its
  `enableGlobalVirtualStore`, add `~/.local/share/pnpm/store` to
  `readablePaths`; an installed package that imports one of your workspace then
  still gets the one in your working tree, or none.
- The compile check of a fix also runs `tsc` then, under `bwrap`. In a project
  where `tsc` fails in a checkout without the fix too, for example because it
  needs generated files that are not in git, or because a package has no
  `tsconfig.json` of its own, that check is skipped. To have one, set another
  command in `execution.fix.buildCommands`.

Python tests use the first of these that has pytest:

1. The environment that you activated: a virtual environment, or one of conda
   other than `base`.
2. The virtual environment `.venv` or `venv` in your repository: the nearest one,
   from the directory of the test upwards. To compile, and to run all tests of a
   project, that is from the project's directory upwards.
3. The first `python` on your `PATH`, if it belongs to no such environment.
   Under `bwrap`, next is the first one that is not in a directory it hides.
4. To compile, and to run all tests of a project, a `.venv` or `venv` from the
   directory of the changed file upwards.

The base and the head use the same. It needs the project's dependencies too. An
editable install (`pip install -e .`, `uv sync`) points at your working tree;
tests import the same package from the checkout instead, so they run the
reviewed code. If that can't be set up, the report notes
`python_imports_unchanged`. Things to know:

- Activate the project's environment if it is somewhere else, or if there is a
  `.venv` that lacks the project's dependencies.
- What is activated is known from the first `python` on your `PATH`. The shims of
  pyenv and asdf count as any other Python.
- Under `bwrap`, tests see little of your home directory. The environment that
  they use is shown, with the exceptions below: read-only, with what you added to
  its `bin/activate`, and with the Python that it was made from. A link that leads
  out of the environment is not followed.
- These aren't shown, so add them to `readablePaths` if tests need them: the `src`
  directory of an environment, where `pip install -e git+https://…` puts
  packages (with your token, if the address had one); a Python that is installed
  in `~` itself; and the directory of a version manager, such as asdf, whose
  `shims` are on your `PATH`.
- The change under review must not choose the programs that run, or what tests
  can see. So a `.venv` that has a file in git, or that is in a submodule or
  behind a link, isn't used. If you activate one that has a file in git, is in a
  submodule, or is itself the top of a repository (`python -m venv .`), it counts
  as any other Python on your `PATH`, and `bwrap` doesn't show it if it is in
  your home directory: add it to `readablePaths` then.
- The `.venv` of another worktree isn't used unless you activate it.
- If you set a command of your own for Python, in any of the settings above, it
  gets the Python on the `PATH` and nothing more. If its environment is in your
  home directory, add it to `readablePaths`, and the Python that it was made
  from if that is there too, such as `~/.local/share/uv/python`.
- An installed copy of the project (`pip install .`) is not changed: tests
  would import the copy.
- A command of your own that sets `PYTHONPATH` has to keep what is in it, as in
  `PYTHONPATH="src:$PYTHONPATH" pytest {file}`.
- Your working tree stays on the import path, after everything else, for what
  no commit has: a clone, a generated module or a new package. A submodule that
  the checkout lacks, as described at the top, comes from there too. They come
  from there as you have them. What git doesn't have inside a package that is
  in the checkout is not found, also not in a submodule, such as a compiled
  module. A test that needs it is reported as not built. Django doesn't start if
  an app without `__init__.py` has a module that no commit has, since the app is
  then in two places.
- The version file that setuptools-scm, hatch-vcs and others write is copied from
  your working tree if it is named `_version.py`, `version.py` or
  `__version__.py`, git has an `__init__.py` beside it, and the `.gitignore` of
  the base and of the head covers it. Not in a submodule. It is the file of your
  last build: build again if the change needs new names from it, or a test can
  fail because they are missing.
- An editable install that setuptools made with `editable_mode=strict`, or that
  meson-python or py-build-cmake made, still leads to your working tree. So does
  a link that git doesn't have, such as one in the environment
  (`flit install --symlink`), and an import that starts above the repository,
  such as `ansible_collections.acme.core`. Under `bwrap` these can't be imported
  if the repository is in your home directory.
- What a package has outside the environment needs a place in `readablePaths`
  under `bwrap`, if it is in your home directory: another directory that you
  installed from, or the `*.egg-info` directory that
  `setup.py develop` leaves in your working tree.

Build caches (`CARGO_TARGET_DIR`, `GOCACHE`, npm, `XDG_CACHE_HOME`) last for
the run and are deleted afterwards. The two checkouts share them, except
`CARGO_TARGET_DIR`: Cargo can mistake one checkout's build for the other's, so
each side builds in its own directory. With no
network, dependencies must already be in the local caches (`cargo fetch`,
`go mod download` beforehand), or set `network: true` in your own
config.

## Cost

A probe pass costs one planning call, one more if its answer can't be read, up
to `repairRounds` repair calls per broken probe, one more call for a probe that
appends to a file that isn't in the repository, one for a probe that fails but
has no location, one for a probe that fails on base too, one judge call per probe
that fails on head only, and the test runs. A corrected probe can need these
calls again, but isn't corrected twice.

With `--execute qedo`, a model costs one call to write it, up to four to correct
it or its driver, and for up to three differences one call to explain it and
what a failing probe costs. It has its own time, three times that of a finding.

Each tested finding costs one to `1 + repairRounds` writer calls, one judge
call, and up to twice `flakeRuns` test runs (one more if base times out, and
at least one for each test that is sent back). The
stage appears as `execution` in the report's per-stage costs and has its own
time budget, so a slow specialist pass does not leave it without time.
