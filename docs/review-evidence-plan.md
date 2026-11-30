# Review evidence plan

## Spec and plan review

Add a read-only `autoreview spec review` command. Review the proposed working
tree spec and plan before implementation. Require stable acceptance criterion
IDs in the spec and references from the plan. Compare with an optional committed
baseline to detect accidental deletions. Check declared dependency edges
against the existing architecture policy. Keep the existing acceptance
criteria judge for reviewing implementation.

Check this with a clean plan, a dropped criterion, an explicit removal, a
missing task, a task with an unknown criterion, and a forbidden dependency.
Include line locations in the CLI and JSON output.

## Diff review verdict

Build on the pinned revisions and existing analysis coverage issues. Distinguish
a complete review with zero findings from a partial review with zero findings.
Make CI able to require completeness and prove that its expected head was the
one reviewed. Keep the report with coverage details when the gate fails. Check
an empty diff, an analysis failure, and a stale head. Keep the verdict usable
by a PR publisher through the JSON report.

A baseline comparison can surface regressions caused by a deletion even when
the evidence on the head did not move. Exercise changed-line output against a
cleanup deletion and use a pre-existing finding as the clean control. Keep
baseline coverage separate so a missing baseline result cannot be interpreted
as evidence of novelty.

## Rule coverage and replay

Use the pinned replay harness to score each expected finding independently.
Add a React lifecycle fix and clean controls and a JVM case with a contract
spanning source and framework configuration. Use those results to choose
where to expand static coverage. Record uncovered cases alongside precision
and recall so analyzer failures stay visible.

Use Alibaba Open Code Review and Qwen Code as source references for review
coverage and revision checks. Validate AutoReview locally with pinned
historical fixes and ReviewBench inputs. The adapter records anchors,
elapsed time, and coverage gaps for repeatable runs.

The first static run completed on
[node-postgres #3650](https://github.com/brianc/node-postgres/pull/3650) with
27 valid locations. One missed high-impact finding was a runtime import
omitted from the npm package. On the same pinned head,
`npm pack --dry-run --ignore-scripts --offline --json` included
`packages/pg-pool/index.js` and excluded the `diagnostics.js` it requires.
This is a candidate for a package-inventory check in the next rule pass.

## Candidates from the source review

- Check GraphQL compatibility on configured schema paths. Start with a
  required input field or field argument added to an existing API with no
  default. GraphQL Inspector distinguishes this from changes confined to new
  types and reports the affected schema coordinate.
  [GraphQL Inspector input changes](https://github.com/graphql-hive/graphql-inspector/blob/7f2f4d7c8700e411e7fe6b460762ca9e635c75c0/packages/core/src/diff/changes/input.ts)
- Check JSX conditionals that can render a numeric zero where the developer
  expects an empty child. Start with operands whose values or types AutoReview
  can establish. Include boolean guards and deliberate numeric output as
  controls. [ESLint React implementation](https://github.com/Rel1cx/eslint-react/blob/e77e634/plugins/eslint-plugin-react-x/src/rules/no-leaked-conditional-rendering/no-leaked-conditional-rendering.ts)
- Preserve related locations in SARIF so consumers can see both sides of a
  cross-file finding. For assisted review, derive coverage from observed input
  access in backends that provide that evidence.
  [Reviewdog diagnostic schema](https://github.com/reviewdog/reviewdog/blob/9c7adad/proto/rdf/reviewdog.proto)
  [Qwen coverage](https://github.com/QwenLM/qwen-code/blob/61555a65/packages/cli/src/commands/review/lib/coverage.ts)
- Add a behavior-to-test pass for changed contracts. Cite the affected behavior
  and the test that asserts it, or identify a concrete missing case. Extend
  the existing design skill to trace public type invariants through creation,
  mutation, and deserialization paths.
  [Claude test analysis](https://github.com/anthropics/claude-plugins-official/blob/0fbfda5/plugins/pr-review-toolkit/agents/pr-test-analyzer.md)
  [Claude type design](https://github.com/anthropics/claude-plugins-official/blob/0fbfda5/plugins/pr-review-toolkit/agents/type-design-analyzer.md)
