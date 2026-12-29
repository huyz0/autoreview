# Qedo models

A [Qedo](https://github.com/huyz0/qedo) model (`.qed`) describes in small steps what
some code may do, with rules that must always hold. `qedo check` looks at everything
that can happen and shows a run that breaks a rule, if there is one.

A model can be a file of its own, or stand in the comments of Go, Rust, Java, Kotlin or
TypeScript code (`// @qedo.model`). It can name the code that it describes, or a
[mapping file](https://github.com/huyz0/qedo/blob/main/design/attached-models.md) does.

When a change edits a model, or a `.qed` file that a model reads with `use` or `refines`,
`autoreview diff` checks the model before and after the change. It needs no language
model and works with `--static-only`. It needs `qedo` on the `PATH`, in a version that
has `qedo links`. `autoreview doctor` says whether there is a `qedo`, but not whether that
version is new enough; a review with models says so.

Generated files and folders such as `vendor` and `node_modules` are left out, as in the
rest of a review. Qedo itself also leaves out folders such as `build`: models
there are looked at only if the change edits a model or a mapping file there.

## What is reported

| After the change | Before the change | Report |
| --- | --- | --- |
| a rule fails | it held | a finding, high |
| a rule fails | the rule or the model is new or has a new name, or the check did not look at everything | a finding, medium |
| Qedo cannot check the model because of a mistake in it | it could, or the model is new | a finding, medium |
| a rule fails or there is a mistake | the same | no finding |
| the check did not finish in its time | | a coverage gap |

- A deadlock, and an error in a step such as a value outside of its range, count as rules.
  Definitions without steps have no deadlock. A model that others read may stop by itself,
  and the report says so if it does.
- There is one finding for each model that fails, with the shortest run that breaks one of its rules.
- The report lists every model that was checked, also those that hold: `modelChecks` in
  `report.json`, "Qedo models" in `report.md`, and `autoreview report models`.
- A model that Qedo did not look at completely is `unfinished` in that list. The reason can
  be a limit in the model, such as `max depth`, or one that Qedo takes by default, such as
  that for states or for the range of an `int`. This is no coverage gap. With
  `explore only where` the model itself says what to look at, so that it can hold, and the
  list says "within the limits of the check (constraint)".
- A model that moved to another file and changed is compared with the one of the same name.
  As that can be another model, a rule that held there and now fails is a finding, medium.
- All errors in steps fail one check of Qedo, which shows one of them. If it shows another
  error than before the change, that is a finding, medium.
- A review checks at most 200 models. More are a coverage gap.
- If the change edits models or mapping files and `qedo` is missing or too old, that is a coverage gap.

## Links to code

When a change edits code, a model or a mapping file, `autoreview diff` also looks up the
code of every model before and after the change. If Qedo found the method of an action
before the change and does not find it now, for example because it has a new name, that is
a finding, medium. It is at the action in the model, also if the change does not edit the
model. There is one for each model, and one for each mapping file of it.

- Links that were broken before, that the change adds or that it removes are no finding.
  An action with a new name in the model counts as removed and added.
- Qedo does not list comments in code that belong to a model in another file, such as
  `// @qedo.model Jar Jar` beside `jar.qed` without rules. Those links are not checked.
- If the change adds syntax that Qedo cannot parse, that is a coverage gap. A model in the
  comments of such code is not checked, as Qedo may miss some of its lines.
- `qedo` is needed only if there were models before the change. If it is missing and the
  change edits only code, the review prints a warning.

It is not yet checked whether the code still does what the model says.

## Settings

In `.autoreview/config.yaml`:

```yaml
qedo:
  enabled: true
  timeLimitSec: 180 # for all models of a review together
```

A time above the trusted
[`execution.linterTimeoutSec`](execution-verified-review.md#limits-of-a-run) counts as that
one. A Qedo that does not end by itself then is stopped about ten seconds later.

`--aspects` without `correctness` leaves these checks out.

## Models of a change that you do not trust

`qedo check` does not run code, but a model can name any file with `use`, and Qedo quotes
some of it if it is no model. A review checks a model only if all that it names is in the
checkout. A model can also be made to need much time or memory. Qedo is stopped after the
time limit, and by the [limits of a linter](execution-verified-review.md#limits-of-a-run).
