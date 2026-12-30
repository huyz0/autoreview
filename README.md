# autoreview

A portable, deterministic-first code review CLI. It reviews a git diff the
way a careful senior engineer would: run the cheap, reliable checks first
(ast-grep patterns, dataflow/taint analysis, complexity metrics, import-cycle
detection), and only spend LLM budget on the parts those checks can't cover.

Deterministic analyzers provide reproducible evidence. Heuristic checks can
still produce false positives. LLM specialists get called in proportion to how risky the diff actually looks,
scored by a triage step that weighs file count, churn, test coverage, and how
sensitive the touched paths are. A small change to a well-tested utility
function gets a quick pass; a large change to authentication code gets the
deep tier.

## What it checks

- **ast-grep pattern rules** for Go, Java, Kotlin, TypeScript, JavaScript,
  and Rust. Rust rules cover resource lifetimes, panic and unsafe preconditions,
  blocking behavior, credentials, and TLS. A Go heuristic also flags an
  immediate `return nil` after checking a failed call in an `error`-returning
  function; review whether suppressing the error is intentional, including
  normal context cancellation. The optional model verifier may check this
  heuristic when enabled and available; static review keeps the warning.
- **Scoped Rust review** resolves explicit imports and local bindings to catch
  discarded assertions in supported parameterized and asynchronous tests, Mockall expectation problems, and
  SQLx, Diesel, and rusqlite query issues without a build.
- **Control-flow analysis** runs taint and call-sequence rules for Go, Java,
  Kotlin, JavaScript, TypeScript, TSX, and Rust. It can trace an HTTP parameter to a
  command execution call or check whether code closes a resource before reuse.
  Go also checks whether typed nil pointers are returned through interfaces.
- **Typed promise checks** can flag unused results from imported TypeScript
  and TSX functions created by a typed factory. Set
  `AUTOREVIEW_TYPESCRIPT_MODULE` to the absolute path of a trusted TypeScript
  installation to enable type verification; Node must also be available.
  The repository-root `tsconfig.json` is used unless
  `AUTOREVIEW_TYPESCRIPT_CONFIG` names an absolute config path or a path
  relative to the repository root, such as `web/tsconfig.json`. Relative
  paths must remain inside the root and resolve separately for each replay
  snapshot. Coverage reports distinguish unsupported compiler APIs, project
  type errors, and configuration failures. The current checker requires the
  legacy TypeScript compiler API; TypeScript 7's native API is not supported.
  Without a configured checker, coverage reports identify the skipped rule. This check
  only covers supported, unambiguous factory and import shapes.
- **Experimental Go error checks** can flag unused `error` results from type-checked calls, including
  supported multi-result assignments and calls passed to uniquely resolved helpers.
  Unresolved receiving helpers are reported as incomplete. Build the probe in `tools/go-error-evidence` and set
  `AUTOREVIEW_GO_ERROR_PROBE` and `AUTOREVIEW_GO_BINARY` to absolute paths of
  trusted executables. Package loading runs Go build tools against the project;
  use only trusted projects. Missing configuration or incomplete analysis is
  reported as coverage limitations. Test packages, cgo, explicit build tags,
  full snapshot verification, and process-tree containment remain unsupported.
  Set `AUTOREVIEW_GO_MODULE_MODE=vendor` to use a consistent vendored Go
  dependency tree without downloads; the default uses cached modules in
  readonly mode. Vendor mode requires a probe built with vendor-mode support.
  Optionally set `AUTOREVIEW_GO_CALLEE_EVIDENCE=1` to include supported resolved
  call identities in finding metadata; this does not change rule decisions.
  The probe requires hashes for every selected package file for this evidence,
  and falls back to result-type analysis if that evidence is unavailable.
  `AUTOREVIEW_GO_ERROR_ORIGIN_EVIDENCE=1` optionally adds conservative
  same-package context-error summaries to finding metadata; these summaries
  do not establish that discarding an error is safe.
  Explicitly configured repository dependencies can also contribute verified
  source summaries; see [the Go probe documentation](tools/go-error-evidence/README.md).
- **Framework checks** flag Go context cancellation missed on a branch or
  through a same-package helper, Java Spring transaction self-invocation,
  and Hibernate reads that initialize a mapped lazy collection for each
  result of a typed query. The Spring check assumes proxy mode. The Hibernate
  check reports a query pattern that should be confirmed in generated SQL.
  Java constructor dispatch and Spring self-invocation trace superclass and
  interface methods declared in the repository. Findings point to the resolved
  declaration or transaction annotation, including in another file.
- **Telemetry checks** flag likely high-cardinality Prometheus and Micrometer
  labels, Go OpenTelemetry spans that can exit without ending, and Java
  OpenTelemetry scopes discarded without a cleanup owner.
- **Test checks** flag equality assertions that compare the same variable
  in supported Testify, JUnit, Kotlin Test, Jest-style, and Rust APIs. They
  also detect discarded MSW `delay` promises imported from `msw` or
  `msw/utils/delay` in JavaScript, TypeScript, and TSX.
- **Complexity metrics** with YAML-configurable thresholds. The
  [stack-by-stack sweep](docs/smell-coverage-sweep.md) lists supported metrics
  for Python, Ruby, PHP, C, C#, Solidity, Elixir, OCaml, and shell. Java, Kotlin,
  and Rust use syntax trees to measure function length, parameters, nesting, branches, and
  explicit returns. Rust also checks required trait items and oversized
  modules. The module rule looks for more than 20 direct declarations and
  at least 300 lines of code in a source file or inline module. Nested
  modules and test-only items are measured separately or excluded.
  Rust feature envy reports an inherent method that uses at least three
  distinct fields of one typed parameter and accesses at least two fewer
  members on its own receiver.
- **Cross-file structure**: import-cycle detection (Go, Java, Kotlin,
  JavaScript, TypeScript, and TSX),
  ArchUnit-style layer rules from `.autoreview/architecture.yaml`, symbol-index-backed
  smells like feature envy and data clumps. Cargo metadata resolves direct
  Rust workspace package boundaries and the build scripts that Cargo runs.
- **golangci-lint and clippy** report into the same finding format. Autoreview
  classifies selected Clippy lints as correctness, performance, or design for
  `--aspects` filtering. Other Clippy lints appear under style. Both build the
  reviewed code, so they are stopped if they use too much time or memory, and
  Clippy runs in a sandbox where bubblewrap works. See
  [Limits of a run](docs/execution-verified-review.md#limits-of-a-run).
- **Affected Go packages** are selected automatically from the changed modules and
  workspaces when the trusted Go toolchain and companion are available. Explicit
  build contexts cover project-specific platforms, tags, and build options.
  Findings in unchanged callers link to the input that changed.
  See [Go review setup](docs/go-review.md) for the rule pack, configuration, and CI evidence.
- **Rust dependency advisories** via optional offline `cargo audit` for
  changed lockfiles.
- **Qedo models** (`.qed`) that the change edits are checked with `qedo check`,
  before and after the change. A rule that held and now fails is reported with
  the run that breaks it. A change to code that a model no longer finds is
  reported too. See [Qedo models](docs/qedo-models.md).
- **LLM specialists** for the things only a model can judge: does this
  actually do what the PR claims, is this abstraction the right shape, is
  this test meaningful or just padding coverage. One of them also looks for
  code and tests that waste CPU or memory, such as a wait that need not
  end or memory that grows without a limit.

Every finding a rule produces gets deduplicated against your own review
history, so the same rule doesn't nag you about the same code twice, and a
rule with too many false positives on your codebase gets flagged for
tuning instead of silently eroding trust in the tool.

## Install

Released binaries cover macOS (Apple Silicon and Intel) and x86_64 Linux.
The Linux build is statically linked against musl, so it has no glibc
version requirement and runs on Alpine as happily as on Ubuntu.

**Script** — downloads the right build for your platform and verifies its
published SHA-256 before installing:

```bash
curl -fsSL https://raw.githubusercontent.com/huyz0/autoreview/main/packaging/install.sh | sh
```

Installs to `~/.local/bin` by default; set `AUTOREVIEW_BIN_DIR` to change
that, or `AUTOREVIEW_VERSION` to pin a tag instead of taking the latest.
If piping a script into a shell isn't to your taste, read it first — it's
[`packaging/install.sh`](packaging/install.sh), about 100 lines of POSIX
sh — or use the manual route below.

**Homebrew**:

```bash
brew tap huyz0/tap
brew install huyz0/tap/autoreview
```

Each release also attaches the formula directly, if you'd rather not add
a tap:

```bash
brew install --formula https://github.com/huyz0/autoreview/releases/latest/download/autoreview.rb
```

**Manual** — grab a tarball from the
[releases page](https://github.com/huyz0/autoreview/releases), check it
against the published `checksums.txt`, and put the binary on your `PATH`.

**From source** — needs [rustup](https://rustup.rs), which installs the Rust version
that `rust-toolchain.toml` names:

```bash
git clone https://github.com/huyz0/autoreview
cd autoreview
cargo build --release
```

The binary lands at `target/release/autoreview`.

Whichever route you take, run `autoreview doctor` afterwards: several
analyzers shell out to tools (`ast-grep`, `golangci-lint`, `qedo`) that aren't
bundled. The review reports missing or failed tools so you can see when
coverage was reduced.

## Quickstart

Check what's available on your machine:

```
autoreview doctor
```

`git` is required. `ast-grep` and `golangci-lint` are optional but unlock
real coverage for their respective checks (missing tools degrade to "that
check is skipped," never a hard failure). One of `claude` (Claude Code),
`pi`, or a local llama.cpp-compatible server is needed for the LLM
specialist tier, but the deterministic analyzers run fine without any of
them.

Review the current branch against `origin/main`:

```
autoreview diff
```

Or a specific range:

```
autoreview diff --base main~5 --head HEAD
```

Findings print to the terminal and get written as JSON, Markdown, and SARIF
under a machine-local cache directory (the exact path is printed at the end
of the run). Source files are read from the selected head commit in a temporary
checkout. Repository-local settings and rule registrations come from your checkout.
For a bare repository, run `autoreview diff` from the Git directory with explicit
`--base` and `--head` refs. Review policy comes from `.autoreview/config.yaml`
at the selected head commit when present. Agent, history location, and sync
settings come from a local config in the bare repository directory or use
defaults. Other repository-local files, such as rule registrations, still
come from the input repository directory.
For a review without model calls, pass `--static-only`. Add `--changed-lines`
to keep deterministic findings whose primary or related location overlaps
added or modified lines. By default, deterministic checks report across touched
files, including findings whose locations are outside the changed hunks.

Collect AI SDK evidence for a Git revision with
`autoreview inventory ai-sdks --ref HEAD`. The JSON inventory identifies source
imports for Python, JavaScript, TypeScript, TSX, Go, C#, Kotlin, Dart, and Swift.
It also records dependencies declared in `package.json` and PEP 621
`pyproject.toml` files, selected Swift framework calls, and web endpoint
candidates.
[Inventory behavior and replay](docs/semgrep-audit/ai-sdk-inventory/README.md).

Use `--no-finding-details` to keep individual findings out of terminal output
while retaining the full reports. Inspect a saved run by ID or by exported JSON
path without running the review again:

```sh
autoreview report --run RUN_ID summary
autoreview report --run RUN_ID findings --severity high --path 'src/**' --limit 10
autoreview report --run RUN_ID show FINDING_ID
autoreview report --file report.json coverage
```

The summary includes the reviewed commit, gate result, coverage counts, and
criterion verdict counts. Use `coverage`, `criteria`, or `warnings` for details.
Use `invariants --id INVARIANT_ID` on the report to read a commit-bound invariant
verdict and its evidence. Invariant verdicts are advisory and retain shadow,
skipped, unverified, and out-of-scope states.
List commands return compact JSON with `total`, `nextOffset`, and `items`.

Export a browser view of a run or discovery catalog:

```sh
autoreview report --run RUN_ID web --output review.html
autoreview report --file report.json web --catalog invariants.json --output review.html
autoreview invariants --file invariants.json web --output invariants.html
```

Open the HTML file in a browser. Search and filter the lists, follow links
between findings, invariants, and their checks, and use browser history to
return to a previous item. A retained-run export includes the current local
inventory alongside the verdicts recorded for that run. An export from JSON
uses the supplied files. The browser view can copy existing approval commands
for local drafts. Those commands run in the repository and use the existing
rule and skill approval workflows.

To approve a draft or accept a saved invariant in the browser, start a local
review session and open the URL it prints:

```sh
autoreview report --run RUN_ID serve
autoreview invariants serve
```

The session listens on loopback. Its URL grants access to the session, so keep
it local and stop the session with Ctrl+C. Rule approval stages the draft in
shadow mode. Accepting an invariant records its wording, conditions, provenance,
and source revision under its invariant directory. Changes to that version
require a new acceptance. The linked check has its own lifecycle. For terminal
use, run `autoreview invariants accept INVARIANT_ID`.

The Java nullability regression check can also report a dereference in an
unchanged caller file when a repository-local static helper gains a direct
null return. The report links the caller, its helper call, and the changed
helper. The initial check resolves class-qualified calls with a unique
signature, follows local aliases and null guards, and recognizes selected
instance methods on strings and repository-local types.

To check Rust dependencies in changed `Cargo.lock` files, pass
`--audit-rust-deps`. Install [cargo-audit](https://github.com/rustsec/rustsec/tree/main/cargo-audit)
and populate its local RustSec database before running the review. Autoreview
uses that database offline and reports scanner failures as analyzer warnings.
The audit covers Cargo's default registry. With `--changed-lines`, the
affected package's name or version range must overlap the diff.

Record feedback on a finding to teach the rule factory what's
actually a false positive:

```
autoreview feedback <finding-id> --fp
autoreview feedback <finding-id> --tp
```

## Configuration

Nothing is required. An empty repo with no `.autoreview/` directory at all
runs with sensible defaults. Everything from budget caps to layer rules to
which context files get fed to specialists is opt-in and documented in
[docs/autoreview-directory-layout.md](docs/autoreview-directory-layout.md).
Model reviewers read the conventions you already wrote for coding agents, such
as `AGENTS.md`, `CLAUDE.md`, and Cursor or Copilot rules
([all files](docs/autoreview-directory-layout.md#instruction-files-of-coding-agents)).
See the [rule settings guide](docs/rule-settings.md) to find a rule by ID,
enable a shared pack, or change a supported threshold.

## Extending the rule set

Rules are declarative YAML (`kind: pattern` for ast-grep, `kind: taint` for
dataflow tracking, `kind: threshold` for metrics, `kind: call-sequence` for
must-follow call ordering like lock/unlock), not Rust code, so adding one
doesn't mean recompiling. Point autoreview at a shared or third-party rule
pack without forking anything:

```
autoreview rules packs find your-org/rule-packs
autoreview rules packs add your-org/rule-packs --pack go-review --ref v1.0.0
autoreview rules packs validate ../rule-pack-in-progress
```

Commit `.autoreview/rulepacks.lock.yaml` and run `autoreview rules packs
install` before reviewing in a fresh checkout or in CI. See the [rule pack
configuration guide](docs/autoreview-directory-layout.md#rulepackslockyaml)
for discovery, updates, and existing registrations.

autoreview can also learn rules from your own history. `rules mine` reads
recurring patterns in what specialists have flagged; several opt-in flags
mine other evidence instead:

| Flag | Evidence |
|---|---|
| `--from-comments` | recurring human PR review comments (GitHub, via `gh`) |
| `--from-bitbucket-comments` | the same, from Bitbucket Cloud |
| `--from-bugfix-commits` | bug-fix-shaped commits in local git history |
| `--from-suppressions` | `// nolint` / `@SuppressWarnings` / `// eslint-disable` comments already in your source |
| `--from-code` | call-pair conventions the codebase already follows |
| `--from-llm-patterns` | conventions an agent proposes from reading sampled files, each mechanically re-verified against the whole repo before it counts |
| `--from-linter-config` | a report comparing your `.golangci.yml`/`.eslintrc`/checkstyle/detekt config against autoreview's own catalog |

Whatever the source, candidates go through the same gate: drafted, benched
against fixtures, approved by a human, then run in shadow mode (tracked but
not surfaced) until they've proven themselves against real feedback.

```
autoreview rules mine
autoreview rules review
```

### Build a draft pack from existing code

Run `autoreview rules packs build` to preview recurring Go method pairs in
the current checkout. Repeat `--scan` to combine evidence from local
checkouts, then select the pairs to turn into draft rules.

```sh
autoreview rules packs build --scan ../service-a --scan ../service-b
autoreview rules packs build --scan ../service-a --scan ../service-b \
  --pair Start:Stop --id service-conventions --output ./service-conventions
autoreview rules packs validate ./service-conventions
```

The draft includes a manifest, call-sequence rules, and scan counts. The
miner counts method names found near each other in Go source. The draft
rules flag explicit returns where a companion call is missing. Review the
scope and test the rules on representative code before trying the pack
with `rules packs add --shadow ./service-conventions`.

### Add a rule to a pack

```sh
autoreview rules packs add-rule ./service-conventions ./new-rule.yaml
```

The command validates the YAML, checks for duplicate rule IDs, and saves a
copy as `<rule-id>.yaml` in the pack directory. For a Git-distributed pack,
run it in the source checkout and commit the change. Consumers tracking
that branch can run `autoreview rules packs update <pack-id>`. Consumers
pinned to a release tag can remove the registration and re-add it with
`--ref <new-tag>`.

### Rules that a review suggests

Some mistakes that a model finds could be found by a fixed rule, for free and
every time. So at its end, a review asks the standard model for a rule for up to
four likely findings, the most severe first. It suggests a rule only if the
rule passes these tests:

- It matches the reported lines, and no longer does with the fix. That is the
  fix suggested for the finding. If there is none, the model has to write one
  along with the rule.
- It matches at most 20 other places in the repository. Only pattern rules are
  tested for this.
- A second question to the model says that other people would make the same
  mistake in other code, and that the rule would find it there.
- No finding of a fixed rule in the same review seems to be about the same
  mistake, no other rule has its ID, and the suggestion shows no credential.

The suggestion is in the terminal, the reports, and `autoreview explain`, with
the command that takes it over. **Nothing becomes a rule by itself.**
`autoreview rules draft <finding-id> --run <run-id>` tests the suggested rule
again and saves it, without a model. It then prints the command that starts it
in shadow mode. Read the rule first: the tests can't show that it is right for
other code. An AI agent that runs reviews should show you the suggestion, and
take the rule over only if you say so.

Each suggestion is also saved in the repository, so that it isn't lost when
the reports in the cache are:

```text
.autoreview/rules/suggested/
├── .gitignore               # ignores this folder
└── <rule-id>/
    ├── rule.yaml            # the rule. You can edit it, `rules draft` tests it again
    └── suggestion.json      # the finding, its commits, and the tested fix
```

- **Nothing in this folder is used as a rule.** `autoreview rules draft` takes
  a rule from it and saves the result in `.autoreview/rules/drafts/`.
- Git ignores the folder, so a review leaves `git status` as it was. To commit
  the suggestions, empty the `.gitignore` in it and commit that too.
- A later review with the same finding tests the saved rule again and doesn't
  ask the model for one. It also asks for none where a saved rule already
  reports the mistake. It tries up to 20 saved rules of the same language and
  category for that. The report says which folder such a rule comes from.
- A pull request can't choose what its own review suggests: the review doesn't
  use suggestions that the reviewed change adds or edits.
- Git may overwrite ignored files without asking when you check out a branch
  that has the same files. Keep a copy of a rule that you edited for long.
- Delete the folder of a rule that you don't want.
- On a CI machine, keep the folder as an artifact, or commit it. To use a
  suggestion from there, copy its folder to the same place in your clone. The
  reviewed commit has to be in the clone too. By default, `actions/checkout`
  checks out a merge commit for a pull request that only GitHub has, so either
  check out the head of the pull request there, or run
  `git fetch origin <commit>` with the commit in `suggestion.json`.
  `actions/upload-artifact` leaves out folders that start with a dot unless you
  set `include-hidden-files: true`.
- A review of a bare repository saves none. `save: false` under
  `ruleSuggestions` turns the saving off.

The cost is in the report as `rule-suggestions`. A quick review, one with
`--static-only`, or one that has used up `--max-usd` or its time, suggests nothing. To turn it
off, put this in `.autoreview/config.yaml`:

```yaml
ruleSuggestions:
  enabled: false
```

### Draft a rule from one finding

```sh
autoreview rules draft <finding-id>
autoreview rules draft <finding-id> --fixed <fix-commit>
autoreview rules draft <finding-id> --proposal proposal.yaml --fixed <fix-commit>
```

The first two commands send bounded excerpts from the recorded commits to your
configured model, unless the review already suggested a rule for the finding.
Then that one is tested again and saved. A model is only asked for a new one if
it no longer passes, for example with `--fixed`.
Use `--proposal` to verify a saved rule without calling a
model. Autoreview checks the proposed rule against the reported lines with
its real analyzer and, when you supply `--fixed`, requires the same file to
be clean at that commit. Without `--fixed`, it tries the rule on the file
with the finding's suggested patch, or with a fix that the model writes along
with the rule if there is none: the rule must no longer match there, but
may match other places in the file that already had the same problem. For a
pattern rule, it also lists where else in the repository the rule matches,
which shows more bugs of the same kind or a rule that is too broad. Drafts
with `files` or `ignores` are refused, and a threshold is only accepted for a
finding about design. Successful drafts are saved as unregistered packs
under `.autoreview/rules/drafts/`. Review their scope before registering one.
A threshold rule changes the corresponding repository-wide metric.
See the [rule DSL reference](.agents/skills/authoring-rules/reference/rule-dsl.md)
for supported rule kinds.

### Replay rules and opt into a merge gate

Use `autoreview rules replay` to compare a built-in rule or a registered custom
call-sequence rule's findings with
hand-labelled lines in complete files at known-bad and fixed Git commits.
The JSON report shows precision, recall, and the lines each case missed or
reported unexpectedly. Set `--suite` to use a different YAML file.

`autoreview rules gate --base origin/main --head HEAD` is an optional CI
check. It uses the base commit's rule allowlist and replay evidence, then
fails on findings from qualified rules that overlap changed lines. Design
and style findings remain advisory. The repository needs enough Git history
for the comparison and replay commits. [Suite format and gate criteria](docs/autoreview-directory-layout.md#replayyaml)

## Language coverage

| Check | Go | Java / Kotlin | JavaScript / TypeScript / TSX | Rust |
|---|---|---|---|---|
| Syntax patterns and complexity | Yes | Yes | Yes | Yes |
| Taint and call-sequence DSL | Yes | Yes | Yes | Supported local and cross-file subset |
| Feature envy | Symbol index | Symbol index | Symbol index | Typed parameters in inherent methods |
| Layer policies | Imports | Imports | Imports | Direct Cargo workspace dependencies |
| Import cycles | Go packages | JVM packages | Relative module imports | Unavailable |

JavaScript and TypeScript analysis and triage recognize JSX, TSX, and
module extensions such as `.mjs` and `.mts`. Rules with
`language: TypeScript` also run on TSX. Use `language: Tsx` to target only
TSX. [DSL reference](.agents/skills/authoring-rules/reference/rule-dsl.md)

Rust call-sequence helper tracking follows supported explicit imports and
unambiguous `crate::`, `self::`, and `super::` module aliases, and supported
named or wildcard `pub use` re-exports. Conditional modules, custom paths,
ambiguous crate roots, and other import forms can limit coverage; a used
unsupported module alias is reported as incomplete where recognized.

Web cycle checks follow static relative imports and re-exports, plus direct
top-level `require` calls in `.cjs` and `.cts` files. They skip type-only
imports, dynamic imports, and unresolved paths. For TypeScript, the nearest standalone `tsconfig.json`
can declare exact or single-wildcard `paths` aliases. Root npm, Yarn, and
pnpm workspaces can contribute declared dependencies with direct, exact
package exports. Config inheritance, recursive workspace globs, and
conditional or glob exports are outside this resolver's scope.

See [antipattern coverage](docs/antipattern-coverage.md) for the current checks
and the evidence needed to expand them.

## Driving autoreview from a coding agent

This repo ships three skills in `.agents/skills/`:

- [`running-reviews`](.agents/skills/running-reviews/SKILL.md) — run a
  review and act on it: interpret the report, explain why a finding fired,
  apply a suggested patch, and record verdicts without corrupting the
  rule-learning loop.
- [`authoring-rules`](.agents/skills/authoring-rules/SKILL.md) — turn a
  recurring pattern into a new deterministic rule, with the DSL reference
  and the validate/register workflow.
- [`discover-invariants`](.agents/skills/discover-invariants/SKILL.md) — find
  conventions in the instruction files and skills of any coding agent, related
  docs, and enforced contracts in code or configuration, for a path or a topic.

Codex, Cursor, GitHub Copilot, Gemini CLI and others find them there. Claude Code
finds them through short files in `.claude/skills/`. An agent that reads both
folders may list a skill twice, and either entry leads to the same text. If your
agent reads neither, ask it to read the skill's `SKILL.md`.

To use the skills in your own project, copy all three folders, which link to each
other, from `.agents/skills/` to the same place there, or to `.claude/skills/`
for Claude Code.

Name the skill in your request, such as "use discover-invariants". Some agents
also have a shortcut, such as `$discover-invariants` in Codex and
`/discover-invariants` in Claude Code, Cursor and Copilot CLI.
Repository-wide discovery looks across architecture, technology choices,
runtime behavior, and quality requirements. It groups supported candidates
by category and shows their rule, path and language conditions, reason, and
links to the exact source lines. Browse the exported catalog or the repository's
saved drafts without running checks:

```sh
autoreview invariants --file invariants.json summary
autoreview invariants --file invariants.json list --path src/api/handler.ts --language TypeScript
autoreview invariants --file invariants.json show INVARIANT_ID
autoreview invariants list --status shadow
```

Use `autoreview rules mine --from-linter-config` to inspect linter evidence while refining a candidate. For flat ESLint configs, the report shows literal declarations with line numbers and scope in source order. Check the actual matching blocks and overrides before binding a rule. [Discovery benchmark](benchmarks/discovery/README.md)

### External review context

Keep selected Jira tickets, Confluence decisions, and relevant PRs in a local
directory. Include links to the original sources in each Markdown file. An
optional `index.md` can group sources by subsystem for discovery. For a large
PR archive, search the archive by subsystem, issue, or changed path and export
the relevant sources into the directory.

For discovery, give your coding agent the directory alongside the repository scope.
For example, ask “Discover storage invariants using the evidence in
`D:\review-context\storage`.” Discovery can read sources in batches and check
which historical decisions still apply to the reviewed revision.

For a diff review, pass the directory explicitly:

```sh
autoreview diff --base origin/main --head HEAD --context-dir /tmp/storage-context
```

The AI specialists read regular top-level `.md` and `.txt` files in filename
order, skipping `index.md`. Use numbered filenames to prioritize evidence.
Repeat `--context-file` to put specific UTF-8 files ahead of the directory.
The shared prompt budget is 12,000 characters, with up to 4,000 per file and
8,000 total from external files. These inputs work outside the Git snapshot.
The configured AI backend receives the selected excerpts as reference material.

The [TWG exporter](tools/twg-context/README.md) prepares a directory for either
workflow from explicitly selected Bitbucket, Jira, and Confluence URLs.

### Review the catalog

Use `invariants --file invariants.json render` for the full Markdown report.
Choose which candidates to save, then use the existing rule or skill review
commands to approve them. `rules review` lists candidate state. Run `rules bench`
to check an individual candidate.

Link a finding to a saved invariant when drafting a rule:

```sh
autoreview rules draft FINDING_ID --run RUN_ID --invariant INVARIANT_ID --fixed FIX_COMMIT
autoreview invariants show INVARIANT_ID
autoreview rules packs add --shadow DRAFT_PATH
autoreview report --run NEXT_RUN_ID invariants --id INVARIANT_ID
```

The draft command requires complete analysis of the evidence it claims to
verify. Registered packs and promoted or shadow pattern rules are checked on
applicable paths. Applied reviewer skills receive a scoped model verdict when
review mode, triage, backend availability, and budget permit. For a linked CI
check, supply commit-bound results with `diff --invariant-ci-results ci-results.json`.
Skill benchmarking tests the proposal with the active skill instructions
against the saved commit pair, using feedback for that specialist. Approval of
an applied proposal can be retried without duplicating its instruction.

## Commands

| Command | What it does |
|---|---|
| `diff` | Review a diff. The main entry point. |
| `report` | Query saved review summaries, findings, and evidence by run. |
| `invariants` | Browse discovery catalogs and saved candidates, including links to their checks. |
| `spec review` | Check acceptance criteria and their plan, and evaluate configured evidence for a Git commit. |
| `doctor` | Check which tools are available and what that means for coverage. |
| `apply` | Apply a finding's suggested patch. |
| `feedback` | Record true/false-positive verdicts on findings. |
| `rules` | Mine, review, bench, and manage the learned rule factory and external rule packs. |
| `skills` | Manage the per-aspect instructions LLM specialists follow, including learned edits to them. |
| `history` | Manage local run and event history, including team sync. |
| `auth` | Log in to GitHub / Bitbucket / an OpenAI-compatible provider; tokens go to the OS keyring. |

Run `autoreview <command> --help` for the full options on any of them.

### Review a spec and plan

Give `.autoreview/spec.md` a title and an `## Acceptance Criteria` section.
Start each criterion with an ID such as `[AC-1]`. In `.autoreview/plan.md`,
add a bullet under `## Tasks` for each planned task with the criterion IDs it
will cover. You can add an optional `## Dependencies` section with bullets in
the form `source-layer -> target-layer`. The review checks those edges against
`.autoreview/architecture.yaml`. When a baseline contains that file, its
policy governs the proposed plan.

```sh
autoreview spec review --base origin/main --json
```

`--base` detects IDs that disappeared from the committed spec. For an
intentional removal, add the ID and reason under `## Removed Criteria`.
Existing criteria without IDs can be migrated by assigning IDs and preserving
their wording. Use `spec review` without a baseline for a first draft. The
command reads the working-tree documents and exits unsuccessfully on findings.

#### Bind criteria to evidence

Add `.autoreview/spec-evidence.yaml` to bind active criterion IDs to checks.
For example, bind `AC-1` to the npm package rule and to a CI smoke test.

```yaml
bindings:
  - criterion: AC-1
    check:
      kind: rule
      id: npm-package-missing-entry-dependency
      path: packages/pg-pool/package.json
  - criterion: AC-1
    check:
      kind: ci
      id: package-smoke
```

The first direct rule binding supports `npm-package-missing-entry-dependency`
and takes the repository-relative manifest path. It runs the npm rule on the
checked commit and covers direct literal imports from shipped JavaScript entry
points within the rule's supported scope. Binding the rule opts that package in.
`github-actions-reusable-workflow-contract` binds to a workflow under
`.github/workflows/` and checks it and its local callers with actionlint.
`openapi-backward-compatibility` binds to a root OpenAPI document present in
both revisions and requires `--base`. It uses oasdiff to compare the checked
commit with the merge base, including local references.

Supply CI evidence as a JSON file from a trusted CI producer. Use stable check
IDs and the full commit ID actually tested by CI. `runUrl` is optional.

```json
{
  "commit": "0123456789abcdef0123456789abcdef01234567",
  "checks": [{"id": "package-smoke", "status": "passed"}]
}
```

```sh
autoreview spec review --head HEAD --ci-results ci-results.json --json
```

`--head` defaults to `HEAD` when the binding file exists or CI results are
supplied. The spec, plan, and bindings come from your current working tree so
you can review edits before committing them. Rule checks use the selected
commit's snapshot, and imported CI results must match that commit exactly.
AutoReview reads the supplied result file and records its verdicts. CI result
statuses are `passed`, `failed`, `skipped`, `cancelled`, and `not-run`.

With evidence enabled, every active criterion needs at least one bound check
and all its checks must pass. An observed failure gives `not-satisfied`.
Skipped, missing, ambiguous, stale, or unsupported evidence gives
`unverified` unless another check already demonstrated a failure. Both
verdicts make the command exit unsuccessfully. This command uses no model.

### Require review coverage in CI

`autoreview diff --require-complete` fails when a review has an analysis gap
or the selected local head ref no longer points at the reviewed commit.
`--expected-head <commit>` also requires the review to match CI's full head
commit ID. Reports are still written when this check fails. The JSON report
stores the exact reviewed commit in `target.commits.head` and the outcome in
`summary.gate`. Downstream publishers can compare that commit with the live
PR head at publication time.

A passed gate means the selected analysis ran without reported coverage
gaps. Findings and criterion verdicts are available separately.

`autoreview diff --new-findings` compares deterministic findings with the
merge base for changed files and the dependencies their analyzers already
follow. It can surface a new finding on an unchanged line, for example when
the patch only deletes cleanup code. Combine it with `--changed-lines` to
keep the normal hunk filter for rules that compare revisions directly. When
the baseline has a coverage gap, the report records it and uses the usual
scope for the affected findings.

To require named MyBatis constructor arguments for Java records, add mapper
globs under `artifactChecks.mybatisNamedRecordArguments` in
`.autoreview/config.yaml`. The check pairs a mapper in `src/main/resources`
with a fully qualified record in the same module's `src/main/java`. Findings
point to the XML argument and the Java record component.

```yaml
artifactChecks:
  mybatisNamedRecordArguments:
    - "**/src/main/resources/mapper/*.xml"
```

To detect files omitted from npm packages, configure
[`artifactChecks.npmPackageCompleteness`](docs/rule-settings.md#check-npm-package-contents).

For opt-in Java and Kotlin Spring checks, profile configuration comparison, and
revision-pinned CI evidence, see [Review Spring changes](docs/spring-review.md).

## Development

```
cargo build --workspace --tests
cargo test --workspace
cargo clippy --workspace --tests -- -D warnings
```

Tests that depend on `ast-grep`, `golangci-lint`, or npm skip themselves cleanly
when those tools aren't on `PATH`, printing what they skipped rather than
failing.

[sccache](https://github.com/mozilla/sccache) is optional. It keeps compiled
crates, so a new checkout or worktree reuses most of them. Turn it on once for
every Rust project on your computer:

```sh
cargo install sccache --locked
```

```toml
# ~/.cargo/config.toml (on Windows, %USERPROFILE%\.cargo\config.toml)
[build]
rustc-wrapper = "sccache"
```

`sccache --show-stats` tells what it reused. It is not in this repository's own
settings, because then nobody could build autoreview without it. CI uses it
through [`.github/actions/rust`](.github/actions/rust/action.yml).

To check selected builtin pattern and taint rules against their positive and
negative fixtures, set `AUTOREVIEW_FIXTURE_RULE_IDS` to a comma-separated list
of exact IDs and run the focused conformance test. For example, in PowerShell:

```powershell
$env:AUTOREVIEW_FIXTURE_RULE_IDS = 'go-weak-random-for-tokens,go-ssrf-taint'
cargo test --offline --locked -p autoreview-core --test rule_pack_conformance every_builtin_rule_fires_on_its_positive_fixture_and_stays_silent_on_its_negative_fixture -- --exact --nocapture
Remove-Item Env:AUTOREVIEW_FIXTURE_RULE_IDS
```

Focused pattern checks require `ast-grep` on `PATH`. Unknown or non-runnable
IDs fail the focused run. Leave the variable unset to run the complete fixture
suite, including in CI.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
