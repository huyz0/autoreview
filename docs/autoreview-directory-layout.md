# The `.autoreview/` directory

Everything under `.autoreview/` is per-repo configuration and state, meant to
be committed alongside the code it governs. It's entirely opt-in: a repo with
no `.autoreview/` directory at all runs `autoreview diff` with sensible
defaults — every file below follows the same "missing file/directory means
'use the default' or 'feature off', not an error" convention.

This is distinct from `~/.cache/autoreview/<fingerprint>/`, autoreview's own
machine-local, gitignored working directory (review history, event logs, git
sync clones, run reports) — see [Where history and reports actually
live](#where-history-and-reports-actually-live) at the bottom.

```
.autoreview/
├── config.yaml                          # main config
├── architecture.yaml                    # layer/import rules
├── rulepacks.yaml                       # local and legacy Git pack registrations
├── rulepacks.lock.yaml                  # commit-pinned Git pack registrations
├── replay.yaml                          # labelled Git cases and optional merge policy
├── spec.md                              # optional acceptance-criteria spec
├── context/                             # free-form docs fed to specialists
├── invariant-drafts/<id>/invariant.json  # saved discovery record and optional check binding
├── rules/
│   ├── suggested/<ruleId>/              #   rules that reviews suggested, ignored by Git, never used as they are
│   ├── drafts/draft-<findingId>-*/      #   rule packs from `rules draft`, not registered yet
│   ├── candidates/<clusterId>/seed.json #   mined rule candidates, pending review
│   ├── shadow/<id>.yaml                 #   approved, running but not surfaced
│   ├── promoted/<id>.yaml               #   graduated, findings surface normally
│   └── rejected/<id>.yaml               #   declined candidates, kept for history
└── skills/
    └── <aspect>/
        ├── instructions.md              #   repo-local override of a built-in skill
        └── proposals/<clusterId>.md     #   mined skill-edit proposals, pending review
```

## `config.yaml`

The main config file, read by every `autoreview diff` run. All fields are
optional — an absent `config.yaml`, or an absent section within one, falls
back to `AutoreviewConfig::default()`
([`crates/schema/src/config.rs`](../crates/schema/src/config.rs)). Top-level
sections:

- `triage` — the scoring inputs that pick a review tier (`quick`/`standard`/`deep`).
- `budgets` — per-tier model choice and spend/agent-count caps.
- `context` — which context providers feed a specialist's prompt (defaults to
  this repo's own `.autoreview/context/**`, the
  [instruction files of coding agents](#instruction-files-of-coding-agents),
  `CONTRIBUTING.md`, `docs/adr/**`, and recent git history).
- `storage` — where history lives, sync mode (`none`/`git`/`remote`), FP/TP
  override thresholds.
- `verify` — Stage 3.5's cheap-model confirmation pass: which analyzer
  categories get a second look by default (`noisyCategories`).
- `agents` — which backend drives specialists
  (`claude-code`/`pi`/`local-llm`/`openai-compatible`) and its settings.
  The hosted `openai-compatible` backend reads its API key from the
  credential store, never from this file — see `auth` below.
- `ruleSuggestions` — `enabled: false` stops a review from drafting fixed rules
  for what the model found. On by default. A suggestion never becomes a rule by
  itself. `save: false` stops a review from writing the suggestions to
  `rules/suggested/`.
- `symindex` — cross-file symbol-index tuning (e.g. `tier4_go`).
- `auth` — non-secret auth settings only, e.g. `github.clientId` for the
  OAuth device flow. Tokens themselves never live here; they go to the OS
  keyring (or a locked-down local file) via `autoreview auth login`.
- `mineFromComments` — opt-in GitHub PR-review-comment mining (see `rules
  mine --from-comments`).
- `mineFromBugfixCommits` — how many commits `rules mine
  --from-bugfix-commits` scans. No `enabled` flag: it only reads local git
  history, so there's no network or auth to opt into.
- `mineFromBitbucketComments` — opt-in Bitbucket Cloud PR-comment mining
  (`rules mine --from-bitbucket-comments`). The `workspace` slug is
  repo-level shared config and belongs here; the Bitbucket credential does
  not.
- `mineFromLlmPatterns` — opt-in LLM-assisted call-pair convention mining
  (`rules mine --from-llm-patterns`). Off by default for privacy: unlike
  every other source, it sends whole sampled file contents to the
  configured agent backend.

## `architecture.yaml`

Declares named layers and forbidden dependencies between them. Autoreview checks
direct imports in changed Go, Java, Kotlin, JavaScript, and TypeScript files.
It also checks transitive package dependencies for Go, Java, and Kotlin.

`internalDependencyBudgets` optionally limits the number of distinct internal
packages imported directly by a Go, Java, or Kotlin package or internal runtime
modules imported by a JavaScript or TypeScript file. Use the exact Go import
path, JVM package name, or repository-relative web source path. Web budgets
count resolved targets once, including supported TypeScript aliases and
workspace exports. Type-only and unresolved imports contribute no edges. Set
a budget of zero to disallow direct internal dependencies. The finding points
to the supporting imports. Budgets work independently of layer rules.

For Rust, the same layer globs match workspace member `Cargo.toml` paths.
Autoreview checks declared direct normal dependencies between those members,
including renamed and inherited workspace dependencies. A violation points
to the dependency declaration. For a changed inherited dependency it can
also point to the workspace declaration. Autoreview applies the policy from
your checkout to the manifests in the reviewed head. The policy covers normal
dependencies.

```yaml
architecture:
  internalDependencyBudgets:
    example.com/app/handler: 4
    com.example.handler: 3
    web/src/handler.ts: 4
  layers:
    - name: handler
      match: ["**/handler/**"]
    - name: repository
      match: ["**/repository/**"]
  rules:
    - forbid:
        from: repository
        to: [handler]
```

## `rulepacks.yaml`

Registers local packs and legacy Git sources. Use `rules packs add <path>`
for local packs and `rules packs refresh` for existing Git registrations.
Both registration files accept `trust: full` and `trust: shadow`. Shadow
packs run during review and their findings appear as suppressed.

```yaml
packs:
  - id: acme-security
    source:
      kind: local
      path: ../shared-rules/acme-security
  - id: acme-perf
    source:
      kind: git
      url: https://github.com/acme/perf-rules
      ref: v1.2.0
    trust: shadow
```

## `rulepacks.lock.yaml`

AutoReview manages this file for packs installed from Git. Commit it so
local reviews and CI use the same commits. A source can be a Git URL or
`owner/repo` shorthand for GitHub. Use your normal Git credentials for
private repositories.

```sh
autoreview rules packs find your-org/rule-packs
autoreview rules packs add your-org/rule-packs --pack go-review --ref v1.0.0
autoreview rules packs list
autoreview rules packs install
autoreview rules packs check
autoreview rules packs update go-review
autoreview rules packs remove go-review
```

Put `rulepack.yaml` at the source root or at the root of each pack under
`packs/`. Give each pack a unique manifest ID and publish a Git tag for
each release. Use `--pack` repeatedly or `--all` to select multiple packs
in scripts. In a terminal, `add` offers a picker when several packs are
available. `--ref` accepts a tag, branch, or commit. Omitting it tracks the
source's default branch on explicit update.

`install` restores the commits in the lockfile. `install --offline`
requires the snapshots to be cached already. `check` reports changed
refs without changing the lockfile. `update` validates the new versions
and writes their commits. Revert the lockfile and run `install` to restore
a prior revision. If a Git host can no longer supply a locked commit,
restore it from a populated cache or publish the commit again.

To adopt an existing Git registration, record its URL, ref, and trust,
remove the old registration with `rules packs remove <id>`, and re-add
the pack from the same source and ref. Pass `--shadow` to preserve shadow
trust. Git sources outside the root or `packs/` layout can continue to
use the legacy registration.

## `replay.yaml`

`autoreview rules replay` reads this YAML file from the working checkout.
Each case labels one rule in one complete file before and after a fix.
Use `tool: autoreview-frameworks` for the Go cancellation and Java framework rules.
Use `tool: autoreview-archgraph` for package and web module import cycles.
Use `tool: autoreview-dockerfile`, `tool: autoreview-docker-compose`,
`tool: autoreview-kubernetes`, or `tool: autoreview-terraform` for the
corresponding artifact checks. Each
snapshot uses its own committed `.autoreview/config.yaml`, so the suite
can change policy activation while keeping the artifact identical.
Use `tool: autoreview-rust` for the scoped Rust analyzer and `tool: ast-grep`
for Rust rules written as YAML patterns.
List the start line of every expected finding in that file. `lines: []`
marks a snapshot where the rule should stay silent. Use the head path on
each side if the fix renamed the file. The fixed commit must descend from
the before commit. Reported precision and recall describe the labelled
files in this suite. A metric with no observations is reported as `null`.
The report includes totals per rule, per language, and per evidence kind.
Cases that cannot be
analyzed appear in `failures` with a reason and are excluded from the scores;
the command exits nonzero if any case fails. Review these failures alongside
the metrics before drawing conclusions about coverage.

Replay also accepts registered custom call-sequence rules, including rules in
shadow-trust packs. It resolves packs from the working checkout, validates and
freezes the selected rule text for both revisions, and reports its pack ID and
SHA-256 in `customRuleSnapshots`. Duplicate custom IDs are reported as case
failures; unresolved packs, invalid rules, mismatched languages, and incomplete
analysis are not scored as clean. Other custom rule kinds are not yet supported
by replay. The optional merge gate remains restricted to qualified built-in
rules and does not use working-checkout packs.

```yaml
cases:
  - name: comparison uses the wrong operand
    rule: {tool: ast-grep, id: go-no-self-comparison}
    evidence:
      kind: historical
      source: 'https://example.org/project/commit/<full object ID>'
      license: MIT
      rationale: 'The fix replaces a self-comparison with a comparison against the intended operand.'
    before:
      commit: '<full object ID of the commit containing the bug>'
      path: internal/search/filter.go
      lines: [42]
    after:
      commit: '<full object ID of the commit containing the fix>'
      path: internal/search/filter.go
      lines: []
```

The optional `evidence` block records the source, license, and label rationale.
Use `historical` for an independently authored fix and `synthetic` for a
constructed regression case. Keep the two groups separate when interpreting
scores; a small labelled sample does not establish population-wide accuracy.

Replay supports built-in pattern, dataflow, and complexity rules, as well
as the `duplicate-code-block` and `duplicate-code-block-normalized` checks. Use `ast-grep`,
`autoreview-dataflow`, `autoreview-complexity`, or `autoreview-duplication`
as the tool name. Install ast-grep for pattern cases. A mismatch makes the
command exit nonzero after printing the results.

For `java-new-nullable-return-breaks-caller`, set `base` on the case to the
commit before the nullability change. Both the before and after revisions
are reviewed against that base. Label the unchanged caller file and the
dereference lines. Use `tool: autoreview-frameworks`.

To enable the CI gate, add a `gate` list to the same file and commit it to
the target branch. For example:

```yaml
gate:
  - {tool: ast-grep, id: go-no-self-comparison}
```

The gate accepts built-in correctness and security rules from ast-grep or
dataflow whose definitions omit `semantic: true`. Every listed rule must
detect a labelled finding in at least three distinct before-and-fix
commit pairs, finish each of those fixed examples with zero findings,
reach at least 95% precision, and miss zero expected findings. Gate commits
must use full Git object IDs. Include representative counterexamples in
the suite to measure how the rule behaves on valid code.

Run `autoreview rules gate --base origin/main --head HEAD` in CI with a
checkout that includes the base, head, and all labelled commits and their
history. Use a trusted installation of Autoreview and a trusted target
branch as the base. The gate reads its policy from that base commit. It
exits nonzero for missing evidence, failed analysis, or findings on
changed lines. The regular `diff` report still includes advisory findings.

## `spec.md`

An optional, free-form spec for the change under review: `# Title`, an
`## Intent` section, and an `## Acceptance Criteria` bullet list. When
present, each criterion is checked against the diff by an LLM judge —
a genuinely different question from "is this code clean" (what every other
stage asks), so it's additive to the finding-based review, not a
replacement. See
[`spec_verify/mod.rs`](../crates/core/src/spec_verify/mod.rs).

## `context/`

Free-form markdown/text files (ADRs, style notes, design docs) automatically
picked up by the default `context` provider and fed into specialist prompts,
subject to a per-item and total char budget. No naming convention — anything
under here matches the default `.autoreview/context/**` glob.

A document can apply to part of the codebase only. Start it with front
matter that lists path globs:

```markdown
---
paths: ["src/payments/**", "**/*.sql"]
---
Amounts are integer cents. Never use floating point for money.
```

Specialists get a scoped document only when the change touches a matching
file, labelled with the globs it covers. Scoped documents are placed ahead of
general ones, up to two thirds of the budget. Documents without
`paths` are always included, as before. The same front matter works on any
file a `docs` context provider selects.

### Instruction files of coding agents

Specialists also get what a team wrote for its coding agents, whichever agent
that is. It needs no setup:

| Files | Read for | Agents |
| --- | --- | --- |
| `REVIEW.md` | the top folder, and each folder above a changed file | review instructions, as in Claude Code and Copilot |
| `AGENTS.override.md`, `AGENTS.md` or `AGENT.md`, the first with text | the same | Codex, Cursor, Copilot and most others |
| `CLAUDE.md`, `.claude/CLAUDE.md`, `.claude/AGENTS.md`, `.claude/rules/**/*.md` | the same | Claude Code |
| `GEMINI.md` | the same | Gemini CLI |
| `.cursor/rules/**/*.mdc` | the same | Cursor |
| `.cursorrules` | the top folder | Cursor, older versions |
| `.github/copilot-instructions.md`, `.github/instructions/**/*.instructions.md` | the top folder | GitHub Copilot |
| `.agents/rules/**/*.md`, `.agent/rules/**/*.md` | the top folder | Antigravity |
| `.devin/rules/**/*.md`, `.windsurf/rules/**/*.md` | the top folder, and each folder above a changed file | Devin, Windsurf |
| `global_rules.md` in `.devin` or `.windsurf`, `.windsurfrules` | the top folder | Devin, Windsurf |
| `.clinerules` (file or folder), `.cline/rules/**` | the top folder | Cline |
| `.kiro/steering/**/*.md` | the top folder | Kiro |
| `.roo/rules/**`, `.roorules` | the top folder | Roo Code |
| `.junie/AGENTS.md`, `.junie/guidelines.md`, `.junie/guidelines/*.md`, `.junie/rules/*.md` | the top folder | Junie |
| `.rules` | the top folder | Zed |

- **A rule for some files** (`paths`, `globs`, `applyTo`, `fileMatchPattern`)
  is given when the change touches one of them. A rule that its agent opens
  only when a description fits is given with that description, if space is
  left after everything else that is for all of the code. Rules that someone
  has to name, and Copilot rules with `excludeAgent: "code-review"`, are left
  out.
- **`@file` imports** are followed four levels deep to `.md`, `.mdc` and `.txt`
  files in the repository, up to 40 for the files of one folder. A `CLAUDE.md` with only `@AGENTS.md`, or a link to
  it, adds nothing twice.
- **Repeated text** is left out: a section that an earlier file already gave,
  under the same headings and for the same files, is not given again.
- **A pull request can't write its own rules.** All these files are read from
  the commit that the change started from. What the change adds, edits, moves
  or removes in them counts from the next review on. This does not hold for
  `config.yaml` and the documents of `docs` providers, such as
  `.autoreview/context/`. Documents there that the change adds or edits come
  after all others.
- **Order when space is short** (4,000 characters for a document, 12,000 for
  all with their labels): documents for a part of the code, up to two thirds of
  the space, the deepest folder first; then the top folder's `REVIEW.md`,
  `AGENTS.md` and `CLAUDE.md`; then `.autoreview/context/`; then the rest.
- Personal files such as `CLAUDE.local.md` are not read.

A config that lists its own `context.providers` replaces the defaults. Add
`agent-instructions` to keep these files:

```yaml
context:
  providers:
    - type: agent-instructions
    - type: docs
      paths: ["docs/style/**"]
    - type: git-history
```

## `rules/`

The lifecycle a mined or hand-authored rule moves through, one directory per
stage — `autoreview rules mine` / `review --approve` / the automatic
promote/demote gate in `diff.rs` / `rules rollback` all move a rule's file
between these directories (see
[`crates/cli/src/commands/rules.rs`](../crates/cli/src/commands/rules.rs)):

1. **`candidates/<clusterId>/seed.json`** — a mined candidate, not yet a real
   rule file, awaiting `rules review --approve`/`--reject`.
2. **`shadow/<id>.yaml`** — an approved rule, running on every `diff` and
   recorded to history, but its findings are suppressed from the surfaced
   report until it earns enough true-positive agreement.
3. **`promoted/<id>.yaml`** — graduated: findings surface normally, like a
   builtin rule.
4. **`rejected/<id>.yaml`** — a candidate or shadow rule that was declined or
   rolled all the way back; kept (not deleted) so the decision has a record.

A promoted rule can demote back to shadow (or a shadow rule reject) either
automatically (the firing-history gate in `diff.rs`) or manually (`autoreview
rules rollback <id>`).

Use `tests/expectations.yaml` in a pattern candidate to check the exact
starting lines of its findings. List fixture paths relative to `tests/`.
Repeat a line if it should have multiple matches. A fixture with no expected
findings uses an empty list.

```yaml
fixtures/mixed.go: [6, 10]
fixtures/clean.go: []
```

`autoreview rules bench <clusterId>` reports every missing or extra finding.
With this manifest, the bench checks the listed fixtures. Existing candidates
can still use the file-level `tests/positive/` and `tests/negative/` checks.

## `skills/`

Per-aspect (`correctness`, `design`, `security`, `performance`, ...)
instructions the LLM specialists use, and the mining pipeline that proposes
edits to them:

- **`<aspect>/instructions.md`** — a repo-local override of that aspect's
  built-in skill. If absent, the built-in instructions apply unmodified. See
  [`crates/core/src/skills/mod.rs`](../crates/core/src/skills/mod.rs).
- **`<aspect>/proposals/<clusterId>.md`** — a mined skill-edit proposal
  (recurring feedback pattern suggesting the skill's own instructions should
  change), awaiting `autoreview skills review --approve`/`--reject`. An
  approved proposal appends to (creating, if absent) that aspect's own
  `instructions.md`, versioned in history for `skills rollback`.

## Where history and reports actually live

Review history (the SQLite store backing shadow-rule tracking, FP/TP
feedback, skill versions), per-run JSON/Markdown/SARIF reports, and git-sync
clones are **not** under `.autoreview/` — they live in a machine-local,
gitignored cache directory keyed by a fingerprint of the repo (path + remote
URL), under the OS cache dir (`~/.cache/autoreview/<fingerprint>/` on Linux):

```
~/.cache/autoreview/<fingerprint>/
├── index.db          # SQLite history store
├── events/            # append-only per-host event log (storage.sync)
├── runs/<runId>/      # report.json / report.md / report.sarif / index.md per run
├── rulepacks/<hash>/  # legacy Git rule pack clones
└── managed-rulepacks/<hash>/  # commit-pinned pack snapshots shared across repos
```

This split is deliberate: `.autoreview/` is the part meant to be reviewed and
versioned with the code (config, rules, skills — decisions a team makes
together), while the cache directory is disposable, machine-local working
state that nothing depends on being backed up. `storage.sync.mode:
git`/`remote` (in `config.yaml`) is what lets a *team* share the event log
across machines without putting any of it in the repo itself. See
[`crates/cli/src/commands/history.rs`](../crates/cli/src/commands/history.rs)
(`history_dir_for`) for the exact fingerprinting logic.
