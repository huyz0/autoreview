# OCaml exception handling replay

This replay checks the pinned OCaml re-raise, lookup, and mutex rules together.
It verifies exact native rule IDs and source lines for the unchanged upstream
sources and independent positive and clean controls.

```sh
python3 docs/semgrep-audit/ocaml-exceptions/replay.py \
  target/debug/autoreview /path/to/semgrep-rules \
  --output /tmp/ocaml-exceptions.json
```

OCaml's compiler selects its special re-raise primitive for the identifier
bound by an exception handler. A plain local alias goes through an ordinary
raise. The native check follows direct local aliases within the handler body
and reports at the raise. The original handler identifier, fresh exceptions,
an explicit backtrace-preserving raise, a shadowed callee, and deferred
closures stay quiet. Deferred alias flow and qualified or unresolved raises
remain open. The pin's line 5 is a genuine direct re-raise, line 13 binds a
value in an ordinary match, and line 25 raises a newly constructed exception.
[OCaml 5.4.0 raise translation](https://github.com/ocaml/ocaml/blob/5.4.0/lambda/translprim.ml#L774-L783).

The native lookup check reports at the three unprotected pinned
`Hashtbl.find` sites. The fourth site explicitly handles `Not_found` in an
exception pattern. The pinned `List.find` examples use an integer as a
predicate and stay quiet. A valid unprotected lookup reports and one with a
local handler stays quiet.

The mutex pin's work between lock and unlock is integer addition, so the
native exception-path check stays quiet. Independent controls show a
potentially raising lookup between lock and unlock and the corresponding
finalizer-managed case.
