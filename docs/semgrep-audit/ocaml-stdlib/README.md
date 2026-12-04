# OCaml standard library parity

Replay the pinned Str slices, Pervasives migration, and integer comparisons
together with project configuration and clean controls.

```sh
python3 docs/semgrep-audit/ocaml-stdlib/replay.py \
  target/debug/autoreview /path/to/semgrep-rules \
  --output /tmp/ocaml-stdlib.json
```

The three pinned byte slices report when the directory's sole ordinary Dune
library or executable explicitly links `str` and uses the default module
selection. The linked fixture preserves its upstream contents. The same source
stays quiet without Str, with restricted modules, with competing stanzas, or
with a sibling Str, String, or Stdlib module. The existing evidence from stock Str calls
also remains available. More complex build graphs and indirect dependencies
remain unresolved. OCaml's Str implementations express the same byte slices.
[Str implementation](https://github.com/ocaml/ocaml/blob/5.4.0/otherlibs/str/str.ml#L24-L28).

The pinned Pervasives value reference reports when the package declares an
unconditional OCaml minimum of 4.08 or later. The same package boundary also
covers the stock `fpclass` type and its constructors. Both files stay quiet
without a compiler declaration. Custom modules and unresolved compiler
constraints remain outside the verified cases.
[OCaml 4.08 release notes](https://ocaml.org/releases/4.08.0) ·
[Pervasives implementation](https://github.com/ocaml/ocaml/blob/4.08.1/stdlib/pervasives.ml#L130-L137).

Both pinned self-comparison calls and the pinned integer self-equality report.
The independent controls for floating-point self-equality, Float.compare,
and distinct integer operands stay quiet. The current detectors require
recognized pure integer terms and standard comparison bindings.
