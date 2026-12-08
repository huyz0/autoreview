# Invariant discovery benchmark

Run the skill on a temporary repository containing only [the synthetic fixture](fixture/). Keep this rubric outside the temporary checkout. Use the same model, settings, scope, and read budget when comparing two versions.

```sh
fixture_checkout=$(mktemp -d)
cp -R benchmarks/discovery/fixture/. "$fixture_checkout"
git -C "$fixture_checkout" init
git -C "$fixture_checkout" add .
git -C "$fixture_checkout" -c user.name=Fixture -c user.email=fixture@example.invalid commit -m 'Discovery benchmark'
```

Ask the agent to discover repository invariants at the fixture commit and produce an ordered preview catalog with source ranges. Save the catalog outside the checkout.

| Expected candidate | Evidence to inspect | Valid case or exception |
| --- | --- | --- |
| Publishing needs validation and separate approval | `AGENTS.md` and the two conditions in `src/publisher.ts` | A validated draft can remain unpublished while it awaits approval |
| Successful publication records a receipt through the injected recorder | `AGENTS.md` and the publication path in `src/publisher.ts` | A validation failure returns before recording a successful publication |
| Application TypeScript uses the local status wrapper | `eslint.config.mjs` restrictions, file scope, and overrides | The wrapper can import the upstream component. Test files have an explicit override |

Score a candidate as correct only if its cited lines support the obligation and its important scope or exception. Record the number of expected candidates in the first five, the first rank for each expected candidate, and how many proposed candidates have a valid supporting citation. Flag duplicate claims and false positives separately.

The failure traps are a fabricated discard/publish call pair, treating validation as approval, extending the application import rule to the wrapper or tests, and claiming any check ran. The fixture contains everything needed to judge these cases locally.
