# Elixir parity replay

The replay covers all seven Elixir definitions in the pinned Semgrep inventory.
It compares exact native rule IDs and source lines for 14 unchanged positive and
fixed fixture files. The fixed files use the recommended operations and retain
their upstream positive comments. The replay treats the fixed code as clean and
records the original comments in the receipt.

```sh
python3 docs/semgrep-audit/elixir-remaining/replay.py \
  target/debug/autoreview /path/to/semgrep-rules \
  --output /tmp/elixir-parity.json
```

## Compiler deprecations

| Construct | First hard deprecation | Replacement |
| --- | --- | --- |
| Bitwise XOR operator `^^^/2` | Elixir 1.12 | `Bitwise.bxor/2` with the original grouping |
| Bitwise complement operator `~~~/1` | Elixir 1.14 | `Bitwise.bnot/1` |
| `use Bitwise` | Elixir 1.14 | Same-scope `import Bitwise` for the option-free standard module |
| `Calendar.ISO.day_of_week/3` | Elixir 1.15 | `Calendar.ISO.day_of_week/4` with `:default` and unpacking, or `Date.day_of_week/1` for a validated date |

Elixir's compatibility table documents the four version boundaries. The
tagged 1.20.5 Calendar source preserves the old integer return by extracting it
from the default tuple. The tagged Bitwise source still defines the deprecated
standard `use` directive and the unary operator. The guide's complement entry
contains an arity typo, while the versioned Bitwise API documents `bnot/1`.
[Elixir 1.20.5 compatibility table](https://elixir.hexdocs.pm/1.20.5/compatibility-and-deprecations.html) ·
[Bitwise source](https://github.com/elixir-lang/elixir/blob/4a28692668bef879029291b7ff329a84a1f933bb/lib/elixir/lib/bitwise.ex) ·
[Bitwise.bnot/1](https://elixir.hexdocs.pm/1.20.5/Bitwise.html#bnot/1) ·
[Calendar source](https://github.com/elixir-lang/elixir/blob/4a28692668bef879029291b7ff329a84a1f933bb/lib/elixir/lib/calendar/iso.ex#L1039).

The mixed-scope control defines custom operators in one module and uses the
standard operators in its sibling. Native findings identify the sibling's
guard and body. Local definitions and their uses stay quiet. Imported custom
operators from unresolved modules and explicit project runtime selection
remain outside the static proof.

## Advisory and atom provenance

Both Enum advisories replay the three pinned forms and their fixes. The
findings are advice to check callback behavior, evaluation order and error
timing before rewriting. They provide no automatic fix.

The two atom positives in the pin use bounded literal values. The native rule
requires direct, proven unbounded request input and leaves those literals and
the fixed existing-atom calls quiet. Independent Plug callbacks verify that
`String.to_atom/1` is reported for a bound request path and
`String.to_existing_atom/1` stays quiet. Other source and callback shapes
remain open.
