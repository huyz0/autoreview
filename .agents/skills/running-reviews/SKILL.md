---
name: running-reviews
description: >
  Runs an autoreview code review over a diff and acts on what it finds —
  interpreting the report, explaining why a finding fired, applying a
  suggested patch, and recording verdicts that feed the rule-learning loop.
  Use when asked to "review this branch/PR/diff", "run autoreview", "what
  does autoreview say about X", "check this change before I push", "apply
  that suggestion", or "mark that finding a false positive". Covers the
  diff/explain/apply/feedback/doctor commands, the report layout, cost and
  tier controls, and the feedback taxonomy an agent must get right.
---

autoreview reviews a git diff in stages: deterministic analyzers first
(ast-grep rules, golangci-lint, clippy, complexity, duplication,
architecture, dataflow), then — depending on a triage score — LLM
specialists for what static rules can't judge. Reports land in a cache
directory, and every finding gets a stable id you can explain, apply, or
give a verdict on.

To author a *new rule* rather than run a review, use the
[`authoring-rules`](../authoring-rules/SKILL.md) skill instead.

## Always check coverage first

```bash
autoreview doctor
```

Check `analyzerWarnings` in the review report for missing tools or failed
analysis. State any coverage gaps alongside the findings. A review with
zero findings only describes the checks that ran.

`doctor` also reports which agent backend is available. Only the one
selected by `agents.backend` (or `--backend`) needs to be there; the rest
are informational.

## Run the review

```bash
autoreview diff --base origin/main --head HEAD
```

Defaults are `--base origin/main --head HEAD`, so a bare `autoreview
diff` reviews the current branch. Flags that matter:

| Flag | Use it when |
|---|---|
| `--max-usd <n>` | **Always set this for an unattended run.** Specialists cost real money; without a cap the only limits are the tier's token/agent budgets. |
| `--tier quick\|standard\|deep` | Override the computed triage tier. `quick` skips the verify pass entirely. |
| `--aspects security,correctness` | Restrict deterministic findings and specialist selection to the named categories. |
| `--static-only` | Run the deterministic review without calling model backends. |
| `--no-finding-details` | Print counts instead of individual findings and keep the saved reports available. |
| `--changed-lines` | Keep deterministic findings with a primary or related location on added or modified lines. |
| `--audit-rust-deps` | Audit changed `Cargo.lock` files using installed `cargo-audit` and its local RustSec database. |
| `--incremental` | Suppress findings already reported in the previous run on this repo — good for re-reviewing after a fixup commit. |
| `--backend` | `claude-code` (default), `pi`, `local-llm`, `openai-compatible`. |
| `--execute repro` | Write and run a throwaway test for each medium-or-worse correctness finding from a model specialist, in sandboxed scratch checkouts. A finding the test reproduces gets confidence 0.95, the `reproduced` tag and the test in `meta.reproduction`. `--execute probe` (deep tier by default) writes tests for the change's intent and reports the ones that fail on head but not on base, as `autoreview-execution` findings. `--execute qedo` is `probe`, and where the order of calls matters and no test caught a bug, it also runs the code by a Qedo model (needs `qedo`). All run code from the change: keep them off for untrusted PRs. Tests run in bwrap when available; `--execute-sandbox none` skips that when the review already runs in a sandbox or container. See [execution-verified review](https://github.com/huyz0/autoreview/blob/main/docs/execution-verified-review.md). |
| `--watch` | Re-run whenever `base...head` changes. Interactive use only, never in CI. |

The run prints its triage score, the tier it picked, the budget, and
where it wrote each report. Two budgets are enforced during dispatch: the
`--max-usd` cap and the tier's `wallClockSec`. Both stop *starting* new
specialists; work already in flight finishes.

## Read the report

The run prints four paths under
`~/.cache/autoreview/<repoFingerprint>/runs/<runId>/`:

- `report.json` — full machine-readable report
- `report.md` — human-readable summary
- `report.sarif` — for CI/code-scanning upload
- `index.md` — one searchable row per finding, grouped by category

Start with `autoreview report --run <runId> summary`. Check the gate, coverage
gaps, warnings, and criterion verdict counts before drawing conclusions.
Use `findings` with path, severity, category, or rule filters and `--limit` to
pick IDs. Use `show <id>` to read evidence from that run. Use `coverage`,
`criteria`, and `warnings` for the corresponding details. For a report outside
the local cache, pass `--file <report.json>` in place of `--run <runId>`.

`report.json` top-level keys: `schemaVersion`, `runId`, `createdAt`,
`target`, `plan`, `findings`, `suppressed`, `costs`, `summary`.

Each finding carries an `id` shaped `f-<16 hex chars>`, plus `severity`,
`category`, `title`, `message`, `location` (`path`, `range.startLine`,
`snippet`), and `source` (`tool`, `ruleId`). Read `suppressed`
separately — shadow-mode rules and incremental-mode repeats land there
deliberately, and they are not part of the review's verdict.

## Explain before you act

```bash
autoreview explain f-4ef61ae0720e6748
```

Prints the locally retained finding and resolves its rule ID against the current
rule catalog or installed rules, including available CWE/OWASP metadata.
Use it whenever you are
about to tell a human a finding is wrong: it distinguishes "the rule is
badly written" from "the rule is right and the code is wrong", and those
lead to opposite actions.

## Apply a suggested fix

```bash
autoreview apply f-4ef61ae0720e6748
```

Only some findings carry a patch. `git apply --check` runs first, then the
patch is tried in a scratch directory. Supported source files must pass a
syntax check before the working tree is written. Review the resulting
diff yourself before committing it; a patch that applies cleanly is not
automatically a patch that is correct.

`autoreview apply <id> --check` runs the patch first, in a scratch checkout
of the reviewed head: the finding must be gone on a static re-run, the
code must build, and the reproduced test and the touched packages' tests
must pass. It prints a label (`verified`, `builds`, `unchecked` or
`rejected`) and does not apply a rejected patch. Prefer it whenever the
finding's language has a toolchain on this machine.

For a finding with no patch, `autoreview fix <id>` asks the configured
model for one and runs the same checks, sending a failed check's output
back for another try. If no test has shown a reviewer's finding yet, it
first tries to write one, which `--no-test` skips. `--apply` writes the fix
when no check failed.
Without it, the fix is saved, and `autoreview apply <id>` applies it later. A
model's fix without a reproduced test stops at `builds`, or at
`unchecked` if the compile check was skipped.

`--execute fix` on `autoreview diff` does the same during the review:
patches from tools, and the reviewer's for correctness findings, are checked, the fixer writes up to `execution.fix.maxFixes`
fixes, and each finding shows `fix verified`, `fix builds` or `fix
rejected`. Only `verified` tool patches are marked safe-autofix.

For a finding with the `reproduced` tag (from `--execute`), or for which
`autoreview fix` wrote a test, `autoreview
apply <id> --keep-test` adds the test that reproduced it to the working
tree as a regression test instead of applying a patch.

## Pass on a suggested rule

A finding of the model can end with `could be a fixed rule`: the review drafted
a rule that would report the same mistake without a model, and tested it on
this code and on a fix. Show the user the rule (`autoreview explain <id>`
prints it), and say what it matches and how many other places it matches. Add
your view: is it right for other code too, or only for this line?

**Never add it on your own.** Only when the user says yes, run the command
that the finding shows (`autoreview rules draft <id> --run <run>`), and then
the `rules packs add --shadow` command that it prints.

Suggestions from earlier reviews are in `.autoreview/rules/suggested/`, one
folder for each rule. They aren't in use, and Git ignores them. If the user
wants a rule changed first, edit its `rule.yaml` there, then run
`rules draft`, which tests it again.

## Record a verdict — get this right

```bash
autoreview feedback <id> --tp
autoreview feedback <id> --doesnt-apply --note "why"
```

This is the highest-stakes thing an agent does here, because these
verdicts drive the automatic promote/demote gate that decides which
rules keep running.

| Verdict | Means | Effect on the rule |
|---|---|---|
| `--tp` | Real problem, worth fixing | Confirms the rule |
| `--fp` | **The rule itself is wrong here** | Counts as evidence against the rule; enough of these demote it |
| `--doesnt-apply` | Rule is valid, just not relevant to this code | Confirms the rule; does **not** count against it |
| `--accepted-risk` | Real, author accepts it | Confirms the rule |
| `--fix-in-followup` | Real, deferred to another PR | Confirms the rule |
| `--missed <desc>` | Something autoreview should have caught but didn't | Feeds skill mining |

**Do not reach for `--fp` as the generic "not doing this" verdict.** The
middle three all mean "the finding was correct and I'm not acting on it",
and using `--fp` for them teaches the system to delete rules that work.
Reserve `--fp` for when the rule genuinely misfired, and say why in
`--note` — those notes are what `skills mine` later turns into guidance.

When in doubt between `--fp` and `--doesnt-apply`, ask: *would this rule
be wrong to fire on this pattern in any codebase?* Yes → `--fp`. No, it's
just this case → `--doesnt-apply`.

## Reporting back to a human

Lead with severity and what to do, not with counts. For each finding
worth raising: what it is, where (`path:line`), and whether you verified
it by reading the code. Say explicitly when a finding came from an LLM
specialist rather than a deterministic rule — the confidence differs.

State coverage gaps plainly: which analyzers were missing, whether the
run hit a budget stop (the output says so), and whether specialists ran
at all. `[info] No specialists triggered for this diff at tier 'quick'`
means the deterministic layer is the *entire* review.

## Don'ts

- Don't equate zero findings with clean code — check `doctor` and whether
  specialists ran.
- Don't run unattended without `--max-usd`.
- Don't record feedback on findings you haven't actually investigated;
  the verdicts are training signal, not bookkeeping.
- Don't commit an applied patch without reading it.
- Don't use `--watch` in CI or any non-interactive context.
