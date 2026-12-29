# Qedo models

A [Qedo](https://github.com/huyz0/qedo) model (`.qed`) describes in small steps what
some code may do, with rules that must always hold. `qedo check` looks at everything
that can happen and shows a run that breaks a rule, if there is one.

When a change edits a model, or a file that a model reads with `use` or `refines`,
`autoreview diff` checks the model before and after the change. It needs no language
model and works with `--static-only`. It needs `qedo` on the `PATH`, in a version that
has `qedo links`. `autoreview doctor` says whether it is there.

## What is reported

| After the change | Before the change | Report |
| --- | --- | --- |
| a rule fails | it held | a finding, high |
| a rule fails | the rule or the model is new, or it is not known whether it held | a finding, medium |
| Qedo cannot check the model because of a mistake in it | it could, or the model is new | a finding, medium |
| a rule fails or there is a mistake | the same | no finding |
| the check did not finish in its time | | a coverage gap |

- A deadlock, and an error in a step such as a value outside of its range, count as rules.
  Definitions without steps have no deadlock, and neither has a model that others read.
- There is one finding for each model, with the shortest run that breaks one of its rules.
- The report lists every model that was checked, also those that hold: `modelChecks` in
  `report.json`, and "Qedo models" in `report.md`.
- A model that Qedo did not look at completely, because it has more states than Qedo's
  limit, is `unfinished` in that list. This is no coverage gap.
- If the change edits models and `qedo` is missing or too old, that is a coverage gap.

It is not yet checked whether the code still follows the model.

## Settings

In `.autoreview/config.yaml`:

```yaml
qedo:
  enabled: true
  timeLimitSec: 180 # for all models of a review together
```

`--aspects` without `correctness` leaves these checks out.

## Models of a change that you do not trust

`qedo check` does not run code, but a model can name any file with `use`, and Qedo quotes
some of it if it is no model. A review checks a model only if all that it names is in the
checkout. A model can also be made to need much time or memory. Qedo is stopped after the
time limit, and by the [limits of a linter](execution-verified-review.md#limits-of-a-run).
