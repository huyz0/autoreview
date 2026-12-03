# Pinned Semgrep audit

[decisions.tsv](decisions.tsv) tracks definitions from
[semgrep/semgrep-rules at a5ad1714](https://github.com/semgrep/semgrep-rules/tree/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2).
The key is the upstream path and rule ID. The inventory includes 2,152 detector
definitions and the starter example in `template.yaml`. It excludes 78 embedded
rule examples from upstream `*.test.yaml` inputs and their fixed counterparts.
Those examples remain fixtures for the actual rules.

The recovered Cloud base is `5fdd60364411c60c0314feb3ed71256f91ecdbae`.
Historical local totals were 2,153 classified definitions, 441 native gaps and
14 pending typed replays. The local ledger and fixture receipts were unavailable.
A pending row in this ledger means its decision still needs to be recovered or
verified in Cloud. Historical totals cannot identify individual rows.

`covered` records verified coverage in the stated scope.
`partial` records verified coverage with a material semantic difference.
`gap` means the proposed native rule is absent or misses the relevant case.
`out-of-scope` records a decision and the reason. A catalog hit alone is not a
coverage verdict. Cite the pinned fixture and controls, runnable native test or
replay, and meaningful differences when confirming a row.
