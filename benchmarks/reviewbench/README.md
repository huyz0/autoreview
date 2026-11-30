# ReviewBench adapter

Run `agent.py` in an environment that supplies the
[ReviewBench agent inputs](https://github.com/review-bench/ReviewBench/blob/86b8fd6/AGENT_CONTRACT.md).
Make `autoreview`, Git, and the analyzers required by the case available on
`PATH`. The adapter uses `/work/repo` by default. Use `--repo` and
`--autoreview` to point at a local checkout and binary.

Set `RB_CONFIG_MODE` to `static` or `assisted`. Static mode is the default.
Assisted mode uses AutoReview's normal model configuration. Set
`RB_CONFIG_BACKEND` to override the configured backend. The initial case in
the review evidence plan uses static mode.

The adapter writes ReviewBench findings to `RB_OUT`. It checks locations
against files at the pinned head commit and records excluded anchors, elapsed
time, coverage, and token usage in the adjacent `.diagnostics.json` file.
An incomplete review produces diagnostics and exits unsuccessfully.

Keep incomplete cases visible when scoring precision, recall, anchors, and
costs. [ReviewBench methodology](https://github.com/review-bench/ReviewBench/blob/86b8fd6/docs/METHODOLOGY.md)
