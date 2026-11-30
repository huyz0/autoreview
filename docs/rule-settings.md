# Find and configure review rules

Use `autoreview rules describe RULE_ID` to look up a built-in rule by its ID.
The command shows its description, a fix example, and related
settings such as its declared severity or default threshold. Add `--json`
for use in a script. For a saved finding, `autoreview explain FINDING_ID`
shows the reasoning for that finding and the backing rule definition when
AutoReview can resolve it.

```sh
autoreview rules list --json
autoreview rules list --subcategories reliability
autoreview rules describe go-copy-into-nil-slice
autoreview diff --base origin/main --head HEAD --static-only --changed-lines
```

`--static-only` runs deterministic analysis without the model stages.
`--changed-lines` limits findings to changed lines, including supporting
locations. To focus a review on a
category, pass an aspect such as `--aspects correctness`. Use the same base,
head, and flags before and after a settings change so you can compare the
results.

## Enable a shared pack

Register a local directory or a Git repository in
[`.autoreview/rulepacks.yaml`](autoreview-directory-layout.md#rulepacksyaml).
The directory must contain `rulepack.yaml` with the same ID as the registration.
Local paths are relative to the reviewed repository root. A Git source can
specify a commit or tag with `ref` and a directory with `subpath`.

```yaml
packs:
  - id: team-go
    source:
      kind: git
      url: https://github.com/example/team-rules.git
      ref: v1.2.0
      subpath: packs/team-go
    trust: shadow
```

Use `autoreview rules packs` to see the registered sources and resolved rule
counts. Set `trust: full` to surface findings. A shadow pack still runs and
records its findings under suppressed results. Remove the entry to stop
loading the pack.

## Change one rule

| What to change | Where to change it |
| --- | --- |
| Severity, message, matching constraints, or file globs for a pattern rule | Edit the rule's YAML in a pack you control. Pattern rules support ast-grep's `files` and `ignores` globs and `severity: off`. |
| A rule from a shared Git pack | Copy the pack locally, edit the rule, and point the existing registration at the local copy. Use one active definition per rule ID. |
| A built-in pattern rule | Edit its catalog definition and rebuild AutoReview. Project registration currently accepts pack sources and trust settings. It has no per-rule override for built-ins. |
| A supported complexity limit | Add a `kind: threshold` rule in a local pack. The engine selects the override by `metric`. Threshold selection is shared by the analyzer across the languages it supports for that metric. |

For example, this rule lowers the cyclomatic-complexity limit from 10 to 8.
A function with complexity 9 now produces a finding. The analyzer continues
to supply its severity and message. If you filter the review by aspect,
include `design` to run the complexity analyzer.

```yaml
id: team-cyclomatic-complexity
language: Go
kind: threshold
category: correctness
severity: warning
metric: cyclomatic-complexity
threshold: 8
message: High cyclomatic complexity
```

Put this file in a local pack with a `rulepack.yaml` manifest and register the
pack with full trust when applying the new limit. Run
`autoreview rules packs validate PATH_TO_PACK`, then use a static review on a
known match and a similar valid change to check your settings.

## Configure checks for project files

Some built-in checks apply to workflows, migrations, or schemas based on
`artifactChecks` in `.autoreview/config.yaml`. The rule's **Enabled by** line
shows the corresponding setting. For example, enable immutable GitHub
Actions references with a boolean, and tell the PostgreSQL check which
migrations your runner wraps in a transaction with path globs.

```yaml
artifactChecks:
  immutableGithubActionRefs: true
  transactionalPostgresMigrations:
    - "db/migrations/**/*.sql"
```

Run a static review on a change to a workflow or a matched migration to
verify the configuration. Other artifact settings take these values.

| Setting under `artifactChecks` | Value |
| --- | --- |
| `githubActionsScriptInputs`, `githubActionsLeastPrivilege` | Enable either workflow check with `true`. |
| `githubActionsWorkflowContracts` | Set to `true` to use actionlint from `PATH` on changed workflows and their local callers. Reports missing required inputs, wrong input types, and invalid output references. Shell and Python linters are disabled. |
| `localeCatalogs` | List entries with a `reference` locale file and its `translations` file paths. |
| `npmPackageCompleteness` | List `package.json` globs of npm packages to check for omitted entry-point dependencies. |
| `postgresRequiredColumns` | Provide a tracked `schema` SQL file and `migrations` globs. The merge-base schema establishes which tables existed before the changed migrations. Use schema-qualified table names and migrations ordered by repository path. |
| `protobufCompatibility` | List the path globs of schemas to compare across the review base and head. |
| `openApiCompatibility` | List tracked root OpenAPI document globs, such as `apis/*/openapi.yaml`. AutoReview compares the merge base and head with oasdiff, including changes in local files referenced by an unchanged root document. |
| `outboxOperations` | List entries identifying `paths`, the imported `databaseWrite` operation, and the imported `brokerPublish` operation. |
| `expressRoutePolicies` | List entries selecting `paths`, an HTTP `method`, and a `route`. Each entry can define `authorization`, `workload`, or `sharedResource` checks. |

Use the [artifact settings schema](../crates/schema/src/artifact_config.rs)
for the nested fields. Spring Boot cookie checks are enabled by the detected
`application*.properties` path. Use the rule description to check which
setting or file detection applies.

### Check npm package contents

```yaml
artifactChecks:
  npmPackageCompleteness:
    - "packages/*/package.json"
```

For each matching package touched by the diff, AutoReview uses npm's offline
pack list to check whether published JavaScript entry points load existing
relative files that the package omits. The rule checks static imports and
re-exports, as well as direct `require` calls in top-level declarations and
standalone statements. Use `--new-findings` to compare package contents with
the merge base when a packaging change leaves the import line untouched.

The rule requires npm on `PATH` and disables package scripts. It skips
private packages and packages with a `prepare`, `prepack`, or `prepublishOnly`
script because those scripts can change which files ship.

### Check OpenAPI compatibility

Add published root documents to `artifactChecks.openApiCompatibility`. Put
`oasdiff` on `PATH` and run `autoreview diff --base main --static-only`.
Relative references resolve inside each Git revision. A missing tool or a
reference outside the checked revision produces an analysis coverage issue.
File reference paths must use letters, digits, dots, underscores, hyphens,
and forward slashes. A schema that changes its reference base with `$id`
also produces a coverage issue.
oasdiff warnings that need a compatibility judgment appear as coverage issues.
Use `--require-complete` to make those issues fail the review.

## Inspect a rule that uses model confirmation

A rule marked `semantic: true` can send a deterministic finding to the
model verifier for a second look. Use a static-only review to inspect the
match and a normal review of the same revisions to inspect the verifier's
result. Confirmation requires a model backend and remaining review budget.
It runs in the standard and deep tiers.

To disable the finding verifier while still allowing model specialists to
review the diff, add this to `.autoreview/config.yaml`.

```yaml
verify:
  enabled: false
```

Use `--static-only` to skip both model stages for a run.
For project-specific specialist checks, edit
[`.autoreview/skills/<aspect>/instructions.md`](autoreview-directory-layout.md#skills).

For detector syntax and fixtures, see the [rule authoring reference](../.claude/skills/authoring-rules/reference/rule-dsl.md).
For a worked example, see the [Go correctness fixes and replay](go-correctness-replay.md).
