# C input, copy, and append bounds

The replay uses one built AutoReview CLI for the pinned files and independent
controls. It analyzes C source diffs without compiling or running the fixture
programs.

```sh
python3 docs/semgrep-audit/c-library-bounds/replay.py \
  target/debug/autoreview /path/to/semgrep-rules
```

- The stdin rule evaluates a single `scanf` conversion into a bound local
  character array. For `%s`, the width leaves room for a terminating null byte.
  The pinned unbounded input has a variable-length destination array.
- The copy rule proves a fixed destination capacity and a `strcpy` literal
  length or a `strncpy` write count. It handles padding writes in the latter.
- The append rule also requires a valid initial string in the destination.
  It reports a literal or bounded literal append when the initial text,
  appended characters, and terminator exceed capacity. An intervening
  reference makes the starting length unresolved.

The pinned copy and append samples pass untyped parameters to the routines
without a visible standard string header. The independent controls supply
bound destinations and known writes. The clean cases include fitting widths,
mutable or escaped append state, unknown source lengths, and macro wrappers.
The [receipt](candidate.json) records the exact findings and declaration
locations.
