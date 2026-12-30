# Accuracy corpus

This corpus measures how often Autoreview's static rules are right on real
code. It extends the 33 pinned replay manifests in `benchmarks/` with 227
labelled cases from 43 permissively licensed projects, and adds the tools
that found and scored them. The manifests reference upstream commits and do
not copy source.

The results below are from one labelling pass by one reviewer (Claude, on
2026-12-17). The sample is large enough to show where the rules stand. It is
not large enough for a precise per-rule estimate, and most rules have only
one or two cases. Treat a rule's numbers as a signal to look closer, not as a
verdict.

## What is in it

| Source | Cases | What it measures |
| --- | ---: | --- |
| Fix pairs from rule-keyed history search | 35 fixes, 9 controls | Recall: did the rule flag a defect a developer later fixed? |
| Seeded sample of whole-repository findings | 183 files | Precision: is a reported finding a real defect of the rule's class? |
| Full static review of 486 fix commits | not labelled | Noise: what a reviewer of each pull request would have been shown |

`labels.yaml` holds the fix pairs. Every candidate that was read and rejected
is listed under `dropped` with a reason; 107 of the 146 were rejected from the
subject line and changed-line summary alone, and say so.
`snapshot-labels.yaml` holds the sampled findings. Each entry lists the lines
the rule reported in the file and the subset that are true positives, with a
one-line rationale. `build.py` turns both files into
`manifests/<owner>--<name>.yaml`, which `autoreview rules replay` reads.
`results.json` is the output of the last `score.py` run.

A finding counts as a true positive when it points at a real defect of the
class the rule describes and a maintainer would reasonably accept a fix.
Deliberate, commented code; test fixtures that are meant to be insecure; and
cases where the claim is technically true but harmless (a constant regular
expression compiled in a five-row test table) count as false positives. Every
other finding of the same rule in a labelled file counts too, because replay
scores whole files.

## Results

Static mode, Autoreview at `d7c62e1`, ast-grep 0.51.4. Replay scored 215
cases. Eight were excluded because analysis was incomplete or a file did not
parse; four snapshot files were skipped because the sampled commit itself
changed them.

| | Value |
| --- | ---: |
| Labelled defect lines the rules flagged on real fixes | 15 of 52 (29%) |
| Sampled whole-repository findings that are real defects | 17 of 262 (6%) |
| Precision over all scored findings | 32 of 291 (11%) |
| Sampled findings that are in test files | 88 of 183 files |

Rules with at least one true positive:

| Rule | TP | FP | FN |
| --- | ---: | ---: | ---: |
| go-resource-not-closed | 8 | 1 | 12 |
| java-resource-not-closed | 3 | 18 | 15 |
| kotlin-resource-not-closed | 1 | 6 | 9 |
| go-unclosed-http-response-body | 1 | 5 | 1 |
| java-print-stack-trace | 2 | 2 | 0 |
| go-defer-in-loop | 2 | 2 | 0 |
| java-equals-without-hashcode | 2 | 1 | 0 |
| ts-tautological-assertion | 2 | 0 | 0 |
| kotlin-equals-without-hashcode | 1 | 3 | 0 |
| java-empty-catch-block | 1 | 4 | 0 |
| javascript-loose-equality | 1 | 4 | 0 |
| go-sql-rows-not-closed | 1 | 1 | 0 |
| go-walk-ignored-callback-error, go-discarded-context-cancel, go-http-server-without-timeouts, java-logged-exception-without-stacktrace, kotlin-inclusive-size-index-loop, ts-discarded-promise-combinator, provider-literal-credential-assignment | 1 each | 0 | 0 |

The other 93 sampled rules had no true positive in their sample. Per-family
and per-rule rows, including recall where it has a denominator, are in
`results.json`.

### What the misses and false positives have in common

- **Resource rules miss non-standard closers.** Most recall misses are
  closeable types the rules do not model: xorm sessions, temp-file-backed
  buffers, Skia images, okio sources, RocksDB iterators, `CloseableHttpClient`.
  The Java rule also reports `ByteArrayOutputStream` and wrappers around
  caller-owned streams, which hold nothing.
- **Tests dominate.** About half the sampled findings, and three quarters of
  the findings introduced by the 486 fix commits, are in test files. The
  `*-test-without-assertions` rules fire on tests that assert through helpers
  or callbacks. Every sampled security finding in a test was a deliberate
  fixture (self-signed TLS, fake credentials).
- **Vendored and minified files are reviewed.** `vendor/` trees and
  `*.min.js` bundles produced findings in docker/cli and serilog.
- **Some rules misfire on a name.** `go-gorm-result-error-ignored` fires on
  `sync.Map.Delete` and router `Delete` registrations.
  `go-sql-rows-not-closed` fires on Prometheus API results.
  `go-unreachable-code` flags the `return` Go requires after `os.Exit` in a
  function literal. `web-window-message-data-before-origin-check` fires on a
  handler whose previous line checks the origin.
- **Duplicate rules.** `kotlin-boxed-primitive-array` and
  `kotlin-boxed-primitive-array-type` report the same locations.

### Noise on fix commits

`mining/mine.py` reviewed 486 fix commits from 35 repositories with
`autoreview diff --static-only --new-findings`. Per 100 commits it introduced
83 duplicate-code findings, 24 other design findings, 22 symbol-index design
findings and 20 correctness findings, mostly `typescript-non-null-assertion` and
`*-test-without-assertions`. 433 of the 486 reviews (89%) failed the gate on
incomplete coverage. The median review took 10 seconds.

### 515-repository train and validation scans

`mining/repos-500.yaml` lists 515 permissively licensed repositories (TS/JS 110,
Python 80, Go 80, Java 70, Rust 50, Kotlin 50, Ruby, PHP and C# 25 each), split
by a hash of the repository name into 363 for training and 152 for validation.
Rule fixes were chosen and tuned on the training scans only; the validation
repositories were scanned once with the binary before the fixes (d7c62e1) and
once with all six fixes merged (#335 GORM, #336 os.Exit, #337 message origin,
#338 helper assertions, #340 Go close detection, #341 JVM in-memory streams).
Repositories tracking more than 6,000 files were skipped. Bundled, vendored and
minified paths (`.yarn/releases`, `dist/`, `vendor/`, `*.min.js`) are left out
of these counts: a third of the training findings were in such files, and
skipping them for every rule is tracked separately.

Validation, 139 repositories scanned both times, bug-class findings:

| Rule | Before | After |
|---|---|---|
| go-test-without-assertions | 4,675 | 203 |
| kotlin-test-without-assertions | 2,476 | 127 |
| java-test-without-assertions | 8,867 | 7,534 |
| go-gorm-result-error-ignored | 219 | 0 |
| java-resource-not-closed | 390 | 229 |
| go-unclosed-http-response-body | 220 | 112 |
| go-sql-rows-not-closed | 87 | 2 |
| kotlin-resource-not-closed | 95 | 56 |
| go-resource-not-closed | 77 | 43 |
| go-unreachable-code | 2 | 0 |
| All bug-class rules | 31,020 | 22,218 |

A seeded sample of 26 removed findings across the changed rules (at most two
per repository) were all false positives: tests that assert through helpers,
resources closed in deferred closures, goroutines or deferred helpers, and
non-HTTP `Do` calls. 6,718 of the remaining Java findings come from one
repository (google/error-prone), whose tests verify through
`CompilationTestHelper...doTest()`. Validation also showed two Java resource
patterns the training scans did not: user classes whose names end in `Writer`
or `Scanner` but are not closeable, and wrappers over an in-memory stream held
in a variable. Fixing those needs a fresh measurement set, since these
repositories have now informed it.

### Resolution rate on real pull requests

`mining/resolution.py` needs no labels. For each merged pull request with at
least two commits, it reviews the pull request's first commit and its final
commit against the merge base. Each review uses `--new-findings`. A finding
from the first review counts as *resolved* if it's gone from the final review
and the author edited the flagged lines in between. Authors never saw these
findings, so the rate is a lower bound. Use it to compare rules with each
other, and one Autoreview version with another. Cursor's Bugbot, Uber's
uReview and ByteDance's BitsAI-CR tune their reviewers on the same kind of
signal.

A first trial (static mode at `836d5b6`, firebase/genkit, the 30 most recent
pull requests, 7 of them merged with more than one commit) gives this:

| Rule | Raised | Resolved | Rate |
| --- | ---: | ---: | ---: |
| duplicate-code-block | 62 | 18 | 0.29 |
| typescript-explicit-any-type | 19 | 3 | 0.16 |
| duplicate-code-block-cross-file | 7 | 3 | 0.43 |
| long-method | 6 | 4 | 0.67 |
| All | 99 | 28 | 0.28 |

Twelve more duplicate-code findings disappeared because the other copy was
edited. Those are reported as `gone-elsewhere` and aren't counted in the rate.
One repository is too small a sample to rank rules; run it over the training
split for that.

### Model-assisted mode

`assisted.py` reviewed each of the 35 fix pairs' defect-reintroducing change
with models enabled (claude-code backend, 2026-12-18, at eb3d321):

| | Model findings | Static findings | Either |
|---|---|---|---|
| Labelled defect lines caught (of 52) | 37 (71%) | 23 (44%) | 44 (85%) |
| Cases with at least one line caught (of 35) | 29 | 22 | |
| Findings per review | 3.9 | 47.3 | |

The model ran in 33 cases. Triage put the other two on the quick tier, which
skips models: ollama's `examples/golang-simplegenerate/main.go` and okhttp's
`CallKotlinTest.kt`. 31 cases went to the standard tier and 2 to deep. The run
cost $17.28 in total; the median review took 161 seconds (maximum 487, deep tier
about 4 minutes). Reported input tokens (2,464) leave out cached prompt tokens,
so the dollar figure is the better cost measure.

Until 2026-12-20 the reviewed change was a commit on top of the real fix,
titled "reintroduce the defect", so the model could read the fix and its
message from the history, and some findings cited it. Both scripts now review
in a fresh repository with only a neutral two-commit history (`blind_pair` in
`assisted.py`). A blind rerun of the 15 Go cases with `execution.py` changed
little: 9 of 21 labelled lines caught within 3 lines (10 before), 13 within 10
lines (15 before), and the same 15 findings reproduced. The figures above
have not been rerun blind.

### Execution-verified mode

`execution.py` reviews the same reverse fix pairs with `--execute repro`
(see `docs/execution-verified-review.md`) and records, for every finding a
test was written for, whether the test reproduced it and whether the finding
matches a labelled defect line. The number to read is the reproduction rate
of matched findings against unmatched ones: reproduction is worth acting on
only if matched findings reproduce clearly more often. It needs backend
credentials and the projects' toolchains. Java and Kotlin have no built-in
test command, so pass one with `--settings` or expect those cases to come
back inconclusive. A finding matches when it starts within 10 lines of a
labelled line in the same file (`--slack`); 3 lines missed findings that
pointed at the call or declaration next to the fixed line. The summary also
counts why attempts were retried (`meta.reproduction.retries`).

Fix pairs only contain changes known to add a defect, so they cannot show
whether execution confirms false findings. `execution_prs.py` reviews
ordinary merged changes instead (recent first-parent commits that do not
look like fixes), records every finding execution tested with its test and
failure, writes label stubs with `--template`, and with `--labels` reports
how often real and false findings were reproduced. A reproduced false
finding is the failure that matters: a false alarm made to look confirmed.

### Fixes that shipped a test

The fix pairs above were labelled by hand. A fix commit that ships a test
needs no such label: the test fails without the fix and passes with it, so a
machine can tell that the bug is there. `shipped_tests.py` collects small
commits of this kind (`mine`), installs each project in a sandbox and runs the
tests three times on both sides (`validate`). `funnel` counts what each step
left out, and why. A run of the tests may take three minutes.
`shipped-tests.yaml` holds the cases that were then read
one by one, with one sentence about the bug, and those dropped: no clear bug,
several fixes in one commit, prose that gives the answer away, or a test that
is not stable or needs one version of Python or Node.

Developers explain a fix in comments next to it, which the review of the
reverse change would show as deleted lines. So both sides leave out the
comment lines that the fix changes. Docstrings and comments behind code stay,
and are a reason to drop a case when they explain the bug.

In Rust, tests are often in the source file itself. A fix that changes one of
those is left out, as the reviewer would see it. A file below `src/` only counts
as a test if its module, or one that it is in, is declared under `#[cfg(test)]`.

TypeScript and JavaScript projects are installed with their own package manager,
and only tests of Vitest and Jest are run. For pnpm and Yarn that needs Corepack.
There is no step that builds the project, but its own install scripts can do so.
The checkouts of autoreview only have what is in git, so a case whose test needs
built files can pass `validate` and is then dropped by hand. Snapshots, tests of
types and demos that a fix changes are the same on both sides, like its tests. A
`/* … */` comment is left out if the fix changes all of its lines.

These projects are code of strangers. Installing and testing them needs
`bwrap`, and runs with a small part of the system in view, without this
shell's environment and with separate caches for each project.

| First run (2026-12-26) | Go | Python | Rust | TypeScript |
| --- | ---: | ---: | ---: | ---: |
| Commits looked at | 1,930 | 2,970 | 20,635 | 3,437 |
| Small fixes with a test | 65 | 51 | 253 | 258 |
| Test shows the bug, 3 of 3 runs | 22 of 43 tried | 24 of 48 tried | 17 of 62 tried | 24 of 77 tried |
| Kept after reading | 12 | 18 | 13 | 12 |

A case is reviewed in both directions: the change that brings the bug in, and
the fix itself as the control. A reviewer that confirms as much on the
control as on the bug tells nothing. `shipped_review.py` does this with a real
model, and `score` prints both next to each other:

```sh
# The machine needs bwrap, the toolchains of the cases (Go, uv, Rust, Node) and a signed-in `claude`. Goes on where it stopped.
python3 benchmarks/corpus/shipped_review.py review --workdir ~/shipped-review/work --out ~/shipped-review/out/reviews.jsonl --max-usd 10
# Findings to judge by hand, without what the tests said about them.
python3 benchmarks/corpus/shipped_review.py template --out ~/shipped-review/out/reviews.jsonl > labels.yaml
python3 benchmarks/corpus/shipped_review.py score --out ~/shipped-review/out/reviews.jsonl --labels labels.yaml
# After more reviews: only the new findings, in a file of their own. `score` takes --labels more than once.
python3 benchmarks/corpus/shipped_review.py template --out ~/shipped-review/out/reviews.jsonl --labels labels.yaml > labels-2.yaml
```

The shipped test is in neither commit, and bwrap hides `/tmp`, the clones, the
results and this repository from the model (`--hide` for a second clone). The
rest of the home directory can be read by a model that reads code of strangers,
though it has no tool that sends anything. `~/.claude` stays in view, so the user's own
instructions for Claude apply as in any review. The control is not an ordinary
change: it shows whether the model can tell the direction. For false alarms on
ordinary changes there is `execution_prs.py`.

First run (2026-12-26, the 28 Go and Python cases of 14 repositories without
pytest's own, Claude Sonnet 5.5 and Haiku 5.5, $7.22 of reported usage, 21 min
with `--jobs 3`), intervals drawn by repository:

| Reviews | Bug | Control |
| --- | ---: | ---: |
| The bug is found, confirmed or not | 27 of 28 (88% to 100%) | |
| The bug is confirmed by a test | 25 of 28 (79% to 100%) | |
| Anything is confirmed by a test | 25 of 28 (79% to 100%) | 1 of 28 (0% to 12%) |
| Anything is found by the model | 27 of 28 (88% to 100%) | 3 of 28 (0% to 21%) |
| Something wrong is confirmed | 0 of 28 (up to 19%) | 0 of 28 (up to 19%) |

Claude read all 51 findings against the fixes; no person has checked these
verdicts. Four of them are on three controls. Two say the same, and the tests
confirm it: the fix of attrs ce89f5d1 broke `pickle` and `copy` of
`FrozenInstanceError`, which is a real bug. The other two are true but minor. One,
in dateutil, only concerns Python 2.7, and its test passed on Python 3.

- `repro` alone confirms the bug in 21 cases. Four more are confirmed only by a
  probe (attrs ce89f5d1, pycparser c0dfbe8c, urllib3 fdbc9b70, dateutil d23ff760).
- Not confirmed: pycparser 0d79e165 was not found, ai-gateway 3d0a76c8 was
  found with a severity too low to be tested and only as a risk, and the test for
  protoactor-go ed0f9099 passed, as it depends on timing.
- In two cases the judge of a probe refused the real bug, because it took what
  the change does for what it is meant to do. `repro` confirmed both.
- Three probes never ran, because they asked to append to a test file that
  doesn't exist.

Rust and TypeScript (2026-12-26, the same models, 8 to 9 min per run with
`--jobs 3`). Rust ran twice; this is the second run, with #398:

| Reviews | Rust, bug | Rust, control | TypeScript, bug | TypeScript, control |
| --- | ---: | ---: | ---: | ---: |
| The bug is found, confirmed or not | 10 of 13 (54% to 100%) | | 11 of 12 (73% to 100%) | |
| The bug is confirmed by a test | 9 of 13 (42% to 92%) | | 11 of 12 (73% to 100%) | |
| Anything is confirmed by a test | 9 of 13 (42% to 92%) | 1 of 13 (0% to 25%) | 11 of 12 (73% to 100%) | 1 of 12 (0% to 27%) |
| Anything is found by the model | 10 of 13 (54% to 100%) | 2 of 13 (0% to 36%) | 11 of 12 (73% to 100%) | 1 of 12 (0% to 27%) |
| Something wrong is confirmed | 0 of 13 (up to 24%) | 0 of 13 (up to 24%) | 0 of 12 (up to 26%) | 0 of 12 (up to 26%) |
| Reported usage, both sides | $3.31 | | $3.25 | |

Claude read these 44 findings too, and again no person has checked the verdicts.

- Both findings confirmed on a control are true. The fix of darling
  d8e65ceb never initializes a flattened field in the struct variants of an
  enum. The fix of tinyspy 5ce2bb7b makes a second `spyOn` ignore its new
  implementation. The one wrong finding, on the control of http 3dd9f5e1, was
  not confirmed.
- Not found: nom 51c3c4e4, darling d8e65ceb, unicode-segmentation afe6c8e6 and
  graphql-yoga ca10da03. The bug of toml was found, but the test used an input that
  doesn't show it.
- The first Rust run ($3.48) confirmed the same 9 bugs and nothing on the
  controls. Its test for toml never ran, as the model put it where Cargo
  builds no test. #398 tells the model where Cargo looks.
- The TypeScript run had Node 24 in `~/.local/node`, which the sandbox didn't show
  before #399. The run listed it in `readablePaths`.

The rates of found and confirmed bugs are probably higher than on everyday
changes. A change that undoes a fix often removes a visible safeguard, the changes
are small, and the model may know some of the projects' later history. The
controls say nothing about false alarms on everyday changes.

To compare two versions of the probes alone, `--probes-only` asks the model for
nothing else and so costs about half. Answers differ from run to run, so do a few
of each version, each in a directory of its own:

```sh
python3 benchmarks/corpus/shipped_review.py review --probes-only --workdir ~/shipped-review/work --out ~/shipped-review/out/old-1/reviews.jsonl --hide ~/shipped-review/out --autoreview ./old
python3 benchmarks/corpus/compare_probes.py --before ~/shipped-review/out/old-?/reviews.jsonl --after ~/shipped-review/out/new-?/reviews.jsonl
```

If the versions differ only in what they do with the tests that the model wrote,
add `--replay ~/shipped-review/out/old-1` for the new one. The model's first
answer is then the one of that run, so what differs comes from the version and from
later answers. (A review that ran out of time has a little more of it, as the
first answer comes at once.) It shows nothing about changes of the prompt for that first
answer, which the guides for each language belong to.

#### Bugs that need an order of calls

`--models` reviews with `--execute qedo`, so a change for which the probes find
nothing can get a Qedo model. It needs `qedo` on the PATH of the machine.
`state-tests.yaml` holds 46 bugs, most of which show only after a certain order of
calls. Both directions of all cases cost about $21:

```sh
python3 benchmarks/corpus/shipped_review.py review --probes-only --models --cases benchmarks/corpus/state-tests.yaml --workdir ~/shipped-review/work --out ~/shipped-review/out/models-1/reviews.jsonl --hide ~/shipped-review/out --max-usd 30
python3 benchmarks/corpus/shipped_review.py template --cases benchmarks/corpus/state-tests.yaml --out ~/shipped-review/out/models-1/reviews.jsonl > labels.yaml
python3 benchmarks/corpus/shipped_review.py score --cases benchmarks/corpus/state-tests.yaml --out ~/shipped-review/out/models-1/reviews.jsonl --labels labels.yaml
```

`model` in each result says whether a model was asked for, and why. Judge
three things: the bugs that only a model finds, what the models cost, and how
many ordinary changes get one, as it has to stay rare. For the last, review recent
commits of other projects with `--execute qedo`; there is no script for that here.

Last full run (2026-12-30, `claude-code` with the default models, each change once,
before the changes that its reviews led to, only the direction that brings the bug in):

| | Bugs of `state-tests.yaml` (46) | Ordinary changes (80) |
| --- | ---: | ---: |
| A model was asked for | | 23 (22 could be run) |
| Found by a probe | 28 | |
| Found only by a model | 6 | 3 |

The 3 findings on ordinary changes were read by hand: all true, one rated too
high. 21 of the 46 bugs were also used to tune the prompts, so the first column is
rather too good. A change with a model cost about $0.40 instead of $0.08, and took
150 s instead of 30 s.

Smaller runs of later versions show what to expect of a single run: 6 of 6 of
the bugs that only a model had found before were found again once, and 4 of 6
another time. The control says little here: 4 of 4 fixes got a finding, 3 of them
about what the fix changes on purpose, as the only commit message is "Update".

Result of asking for inputs on which the code before and after the change differ
(2026-12-27, 53 cases of all four languages without pytest's own, three runs of
each version, both with #403, intervals of the difference drawn by repository):

| A probe catches something | Without | With | Difference |
| --- | ---: | ---: | ---: |
| Bug, all 53 cases | 60% | 74% | +14 points (6 to 24) |
| Bug, the 35 training cases | 58% | 74% | +16 points (6 to 28) |
| Bug, the 18 validation cases | 63% | 74% | +11 points (-2 to 26) |
| Control, all 53 cases | 1% | 2% | +1 point (0 to 3) |
| Reported usage per review | $0.059 | $0.061 | |

- An earlier measurement of the same prompt, before #403, had 59% against 68%.
  Two sets of three runs of the same old version differed by 2 points, so a
  difference of that size is noise.
- Of the 5 probes caught in 3 control reviews with the new prompt, 3 show true
  defects of the shipped fixes (attrs ce89f5d1, darling d8e65ceb). The other 2
  report that `FrozenError.msg` is no longer an attribute of the class. That is
  a side effect of how attrs ce89f5d1 fixes its bug, and counted here as wanted.
  The old prompt had no such finding in these runs.
- On 50 ordinary changes, one run each, before #403: something caught on 1 change
  without, on 5 with it. Of the 6 findings with it 4 are real defects, 1 is a
  real break that was probably wanted, and 1 is wrong.
- Claude read the findings on controls and ordinary changes, not each one on a
  bug; no person has checked the verdicts. In every bug case the old code is
  right, as the change undoes a fix, which favours this prompt.

Result of correcting a probe that fails on base too (2026-12-27, the same 53
cases, the three runs with the new prompt above against three that replay them):

| A probe catches something | Without | With | Difference |
| --- | ---: | ---: | ---: |
| Bug, all 53 cases | 74% | 78% | +4 points (-1 to 9) |
| Bug, the 35 training cases | 74% | 79% | +5 points (-2 to 12) |
| Bug, the 18 validation cases | 74% | 76% | +2 points (0 to 6) |
| Control, all 53 cases | 2% | 3% | +1 point (0 to 2) |
| Reported usage per review | $0.061 | $0.065 | |

- 11 probes on a bug had been dismissed as they failed on base too. Corrected, 8 of
  them catch the bug, 7 of which add a catch to their review. Ten of the 11 only had
  a mistake in their own setup. The interval includes 0, as the corrections are in
  few repositories and other results change by chance.
- The runs with it also have #404 to #408, which the others lack, so the table isn't
  only the effect of the corrections. The 7 catches above are. The hint on Jest's
  `expect`, which came with the corrections, isn't measured, as the replayed first
  answers were written without it.
- On controls 12 probes were corrected. 9 pass, and 3 show the true defects of
  attrs ce89f5d1. In 50 ordinary changes 5 were corrected, and all pass.
- No correction led to a wrong finding, by Claude's reading; no person has checked
  the verdicts.

To compare two versions of the stage that writes tests for the reviewers' findings, let
both work on the same findings. Without `--probes-only`, `--replay` answers the
reviewers from an earlier run, and only the later stages ask the model. Both replay
the first run, so that their costs can be compared:

```sh
python3 benchmarks/corpus/shipped_review.py review --repro-only --workdir ~/shipped-review/work --out ~/shipped-review/out/first/reviews.jsonl --autoreview ./old
python3 benchmarks/corpus/shipped_review.py review --repro-only --workdir ~/shipped-review/work --out ~/shipped-review/out/old-1/reviews.jsonl --hide ~/shipped-review/out --autoreview ./old --replay ~/shipped-review/out/first
python3 benchmarks/corpus/shipped_review.py review --repro-only --workdir ~/shipped-review/work --out ~/shipped-review/out/new-1/reviews.jsonl --hide ~/shipped-review/out --autoreview ./new --replay ~/shipped-review/out/first
python3 benchmarks/corpus/compare_repro.py --before ~/shipped-review/out/old-1/reviews.jsonl --after ~/shipped-review/out/new-1/reviews.jsonl
```

Result of asking the test writer to follow the finding's input through the code
before it writes the test (2026-12-27, the 53 cases, three runs without against two
with it on the same findings, $18.92 with the first run's reviewers):

| Findings on a bug | Without | With |
| --- | ---: | ---: |
| Reproduced | 126 of 147 (86%) | 87 of 98 (89%) |
| The test passed on the bug | 11 of 147 (7%) | 4 of 98 (4%) |
| The judge's answer couldn't be read | 3 of 147 (2%) | 3 of 98 (3%) |
| Usage per review, without the reviewers | $0.026 | $0.029 |

- The gain is within what other runs would change by chance. Two bugs that were
  mostly missed, svg-pathdata 72ad8cf7 (0 of 3) and urllib3 a164d79c (1 of 3), were
  reproduced in both runs with it.
- The three findings reproduced on controls are the same with and without it, and
  real, by Claude's reading; no person has checked them.
- All six answers of the judge that couldn't be read said that the test shows the
  bug, and had a quote or a backslash in the reason that wasn't escaped. These
  count since then.

`stand_in.py` needs no model and no credentials. A program in the place of
`claude` reports the bug and "writes" the shipped test. That test is known to
fail on the head and pass on the base, so any other result is a fault or a
limit of autoreview, which no model could make up for in this project. It takes
`shipped-tests.yaml` or the output of `validate` as `--cases`. Run it
after changes to how tests are run. A Rust or TypeScript test is added to the project as
autoreview asks a model to, under a name of its own, and first runs in the
sandbox of `validate`. If it doesn't show the bug there, the result says nothing
about autoreview.

Of all cases whose test shows the bug, before any was dropped, autoreview runs
the test of all 22 in Go, 21 of 24 in Python, all 15 in Rust and 18 of 23 in
TypeScript that have a single test to run (2026-12-26, Node 22). It can't run
pytest's own tests (3), tests that need files that a build of the project writes
(3), and abitype, which needs Node 24 (2).

Result (2026-12-26, with #388, on a machine whose system Python has pytest):
all 22 Go cases and 21 of the 24 Python cases work, one of them (anyio
f94ec6b1) only in the second run, as its test can fail under load. Before #387 and #388 a
project's tests ran with the system's Python, which lacks its dependencies,
and three cases lacked a `_version.py` that git ignores.
The three that are left are pytest's own: they test the tool that runs them.
Two of them are in the list, so leave them out of a rate of confirmed bugs.
hollywood ea125b20 is a race that a slow run can miss: it was missed under
`strace`. Run a case that fails once
more, with a new `--out` and without other load.

### Checked fixes

`fix.py` reviews the same blind fix pairs with `--execute repro`, then runs
`apply --check` on every tool patch (clippy, golangci-lint, ast-grep `fix:`)
and `autoreview fix` on the findings nearest the labelled defect,
reproduced ones first. For each model fix it records the label (`verified`,
`builds`, `rejected` or no fix), the tries it took, its reported usage,
whether it touches the labelled lines and whether it leaves the file exactly
as the developer's own fix did. Correctness needs a person: hand labels go
in a YAML file passed with `--labels`, and the summary counts wrong
`verified` fixes. `--max-usd` (default 10) stops starting new cases once
the reported usage passes it.

First run (2026-12-20, 15 Go fix pairs, $4.31 of reported usage, 35 min):
the fixer tried 10 findings. 2 came out `verified`, 4 `builds`, 1
`rejected`, and 3 got no fix. Both verified fixes were the reproduced
defect, and both were hand-checked as correct. One of them left the file
exactly as the developer's fix did. Of the 6 findings that were the labelled
defect itself, 5 got a usable fix that a hand check found right. The other
4 were nearby lint findings. That is short of the default-on bar (at least
1/3 verified, at least 10 hand-checked), so `--execute fix` stays opt-in.
The run surfaced three bugs, now fixed: one-hunk patches 100 times the
size of the change, 7 of 17 tries lost to unreadable JSON answers, and
targets not sorted by distance. Mechanical fixes weren't measured, because
golangci-lint and ast-grep weren't installed.

`shipped_fixes.py` judges fixes without a person: it applies each one to the bug of
a fix that shipped a test (see above) and runs that test, which neither the
fixer nor the model that wrote its test has seen.

```sh
python3 benchmarks/corpus/shipped_review.py review --fixes --workdir ~/shipped-review/work --out ~/shipped-review/out/fixes/reviews.jsonl --hide ~/shipped-review/out --max-usd 20
python3 benchmarks/corpus/shipped_fixes.py judge --workdir ~/shipped-review/work --out ~/shipped-review/out/fixes/reviews.jsonl --judged ~/shipped-review/out/fixes/judged.jsonl
python3 benchmarks/corpus/shipped_fixes.py score --out ~/shipped-review/out/fixes/reviews.jsonl --judged ~/shipped-review/out/fixes/judged.jsonl
```

First run (2026-12-27, the 53 cases of all four languages without pytest's own,
Claude Sonnet 5.5 and Haiku 5.5, $5.91 of reported usage, 25 min with 3 to 4 jobs):

| Fixes | Pass the shipped test | Fail it |
| --- | ---: | ---: |
| `verified` | 36 | 1 |
| `builds` | 1 | 1 |

- 35 of the 53 bugs got a fix that passes. 27 of the 39 fixes restore the
  developer's code exactly, as the reviewed change deletes it and so shows it. Of
  the 12 others, 10 pass. On ordinary changes the rate is probably lower.
- The `verified` fix that fails is incomplete: unicode-segmentation afe6c8e6 has the
  bug in the iterators of both directions, and the finding named only one.
  The other one, botocore 34d8a320, is right, but its shipped test needs a
  helper that only the developer's fix has.
- 11 findings of the real bug got no fix. In 6 the test didn't show the bug (4
  passed on it, 2 were refused by the judge), 4 had a severity too low to be
  tested, and 1 needed changes in files that the fixer must not touch. In 5
  cases the model found nothing.
- Fixes that break other tests: one was listed, for tests of anyio that also
  fail now and then with the developer's fix.
- Claude read these results; no person has checked them.

## Reproducing

The miners need full clones under one working directory, named
`owner__name`. `score.py` fetches the commits it needs if a clone is missing.

```sh
cargo build --release -p autoreview-cli
export PATH=$PWD/target/release:$PATH
work=/tmp/corpus-work

# Score the committed corpus.
python3 benchmarks/corpus/score.py --workdir $work --json /tmp/results.json

# Find and probe new fix-pair candidates, then label them in labels.yaml.
python3 benchmarks/mining/search.py --workdir $work --out /tmp/hits.jsonl
python3 benchmarks/mining/probe.py /tmp/hits.jsonl --workdir $work --out /tmp/probed.jsonl
python3 benchmarks/mining/show.py /tmp/probed.jsonl --workdir $work --rule go-resource-not-closed

# Sample whole-repository findings, then label them in snapshot-labels.yaml.
python3 benchmarks/mining/snapshot.py --repos benchmarks/mining/repos.yaml --workdir $work --out /tmp/snap.jsonl
python3 benchmarks/mining/sample.py /tmp/snap.jsonl --workdir $work --count 20

# Regenerate the manifests after editing either label file.
python3 benchmarks/corpus/build.py --workdir $work

# Review the fix pairs with models enabled (needs backend credentials).
python3 benchmarks/corpus/assisted.py --workdir $work --out /tmp/assisted.jsonl --autoreview target/release/autoreview

# Check model findings by running throwaway tests (needs credentials and toolchains).
python3 benchmarks/corpus/execution.py --workdir $work --out /tmp/execution.jsonl --autoreview target/release/autoreview --only .go --prefetch

# Check fixes: tool patches with apply --check, model fixes with autoreview fix.
python3 benchmarks/corpus/fix.py --workdir $work --out /tmp/fix.jsonl --autoreview target/release/autoreview --only .go --prefetch --max-usd 10
python3 benchmarks/corpus/fix.py --workdir $work --out /tmp/fix.jsonl --summary-only --labels /tmp/fix-labels.yaml

# Measure false alarms on ordinary merged changes, then label and score them.
python3 benchmarks/corpus/execution_prs.py --workdir $work --out /tmp/prs.jsonl --autoreview target/release/autoreview --repos gin-gonic/gin caddyserver/caddy --prefetch
python3 benchmarks/corpus/execution_prs.py --workdir $work --out /tmp/prs.jsonl --template /tmp/prs-labels.yaml
python3 benchmarks/corpus/execution_prs.py --workdir $work --out /tmp/prs.jsonl --labels /tmp/prs-labels.yaml

# Collect fixes that shipped a test, then prove that autoreview can run those tests (needs bwrap, Go, uv).
python3 benchmarks/corpus/shipped_tests.py mine --workdir $work --repos benchmarks/mining/repos-500.yaml --limit 10 --per-repo 6 --out /tmp/mined.jsonl
python3 benchmarks/corpus/shipped_tests.py validate --workdir $work --candidates /tmp/mined.jsonl --out /tmp/valid.jsonl
python3 benchmarks/corpus/stand_in.py --workdir $work --cases /tmp/valid.jsonl --out /tmp/stand-in.jsonl

# Measure which findings authors resolve before merging (training split).
python3 benchmarks/mining/resolution.py --workdir $work --out /tmp/resolution.jsonl --per-repo 30
python3 benchmarks/mining/resolution.py --out /tmp/resolution.jsonl --summary

# Measure pull request noise on fix commits.
python3 benchmarks/mining/mine.py --workdir $work --out /tmp/commits.jsonl --per-repo 12
python3 benchmarks/mining/summarize.py /tmp/commits.jsonl --markdown
```

The sample in `snapshot-labels.yaml` was drawn with `sample.py`'s default seed
from scans of the first 47 repositories in `repos.yaml` and
`search-repos.yaml`, at the upstream heads of 2026-12-17.

## Not covered yet

- Model-assisted mode in CI. `assisted.py` needs a backend with credentials, so
  it runs on a developer machine, not in CI or a cloud container.
- These cases are not in the `pinned-replay` CI job. Replaying all 43
  repositories takes about three minutes on four cores after the clones exist,
  but fetching them would make that job much slower.
