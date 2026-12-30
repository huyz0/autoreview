# Extract and categorize repository invariants

## Find the policy sources

List tracked paths at the chosen revision with `git ls-tree -r --name-only <revision>` or the Git host's equivalent. Group the results by component or source family. Use the root guidance and contribution index to locate policy tucked away in a docs site, a feature directory, or a skill reference. Look at nested guidance to see where a project-wide rule has a narrower scope or an exception.

Within a source, scan headings and requirement words such as `must`, `only`, `never`, `required`, and `except`. Also read checklist questions, named CI checks, lint comments, examples labeled as failures, and descriptions of fixes that established a recurring rule. These can carry requirements without normative words. Ignore generated copies when there is a canonical source. When a check or checklist points to another guide, follow it to find the precise trigger and allowed exceptions.

## Identify candidates

An invariant is a recurring obligation a reviewer can apply to a concrete change. Look for required or forbidden behavior, boundaries, compatibility promises, file or dependency constraints, mandatory evidence in a change, and explicit exceptions. A worked example can explain the expected behavior. Check the surrounding text before treating the example itself as policy.

For each paragraph, list item, or named check, ask what change triggers it, what a reviewer can observe, which exceptions apply, why the project imposes it, and where the source proves those details. Drop one-time tasks, status updates, setup recipes, and generic advice. Use repeated code as a lead for an inferred convention. Look for counterexamples and keep the claim tentative when the intended obligation is unclear.

Split obligations when one can fail while the other passes and each gives a reviewer a different action. A database migration can preserve old reads, omit its rollback, or omit a test against existing data. Each failure calls for a different fix. Keep allowed alternatives inside the same rule when they satisfy the same obligation. Merge repetitions of the same trigger, obligation, and exceptions, retaining the strongest source links. Resolve conflicting scopes against the project's documented precedence and report unresolved conflicts.

Gate documentation can describe both an intended invariant and a narrower implementation. Record what the check actually recognizes, where it runs, and any documented blind spots. Preserve rules requiring human judgment. Candidate counts should come from the evidence, with existing enforcement recorded on each relevant candidate.

## Decide what the evidence supports

- **Declared** means a maintained project source states the obligation. Cite the exact rule and any applicable exception. Check the status of a proposal, ADR, or roadmap item. Label an accepted requirement for an unimplemented surface as planned. Treat unaccepted proposals as leads. An external standard supplies requirements only to the extent the project adopts it. Cite the adoption and the applicable section or version.
- **Enforced** means a constraint, test, or gate implements a check. Identify the effective configuration, targets, exclusions, failure mode, and whether it blocks, warns, or reports. Existing enforcement can coexist with declared or inferred intent. A fixture, CI setting, or disabled test alone may reflect a limited scenario or backlog item.
- **Inferred** means independent callers, checks, tests, traces, or history support a specific obligation without an explicit declaration. Treat copied implementations and tests driven by the same helper as related evidence. Look for a legitimate exception or a failing case that would falsify the rule. Describe what remains uncertain. A widespread pattern can still be incidental.
- **Unresolved** means evidence conflicts or the intended behavior cannot be distinguished from an implementation accident. Capture it as a question or coverage gap. In history, read the change and its regression test or incident follow-up when available. An accepted fix can establish a narrow contract. A rejected proposal, stale workaround, single waiver, or open issue requires more support.

## Assign a primary category

Use the rule's purpose to choose one primary category. The source file, verifier type, and programming language do not drive this choice. Use optional tags for component or cross-cutting themes when they help readers filter. Omit empty groups and allow another category when the project has a distinct concern the defaults do not cover.

| Category | Use for |
| --- | --- |
| Backward compatibility | Preserving an existing wire format, public API, persisted data, or interoperability contract. |
| Documentation | Updating a ledger, recording a rationale, citing upstream code, or documenting a gate's limits. |
| Architecture | Package and folder responsibilities, dependency direction, allowed entry points, and ownership across components. |
| Technology and platform | Approved frameworks and stack choices, supported runtimes or platforms, and mandatory integration adapters. |
| Functional correctness | Preserving domain semantics, following valid state transitions, and returning the expected result. |
| Performance and scalability | Latency, throughput, capacity, bounded resource use, and behavior as load or data grows. Split these when the project tracks them separately. |
| Cost and efficiency | Cost or consumption budgets per request, tenant, job, or environment. |
| Security and privacy | Memory safety, trust boundaries, authorization, validation of untrusted data, or protection and lifecycle of sensitive data. Use Security or Privacy on its own when that is clearer. |
| Test coverage | Required fixtures, test assertions, negative cases, and coverage thresholds. |
| Reliability and operations | Recovery, retries, availability, operational signals, disaster recovery, and release safety. |
| Data integrity | Stored or processed data constraints, atomic updates, reconciliation, and lineage. |
| Accessibility and internationalization | Assistive and keyboard interaction, locale behavior, and text or time representation guarantees. Use either category independently when useful. |
| Build and supply chain | Reproducible artifacts, declared build inputs, dependency policy, provenance and release artifact identity. |
| Maintainability and change control | Required extension points, lifecycle of deprecated code, and coordinated changes to owned components. |

For ambiguous cases, ask what failure the rule is meant to prevent. Requiring a benchmark as evidence for an optimization belongs under Performance. Requiring a test to assert outcomes belongs under Test coverage. Requiring bounds validation before allocating from untrusted data belongs under Security. Requiring code to keep producing data accepted by an existing reader belongs under Backward compatibility.

## Review coverage before reporting

Look for gaps by component and by category. Check representative entry points and the boundaries they cross, including asynchronous work, persisted state, deployment, and other runtimes when present. Use the [invariant patterns guide](invariant-patterns.md) to choose the next source and a failure case to inspect. A category can stay empty after this check. Report unread sources or areas as gaps, and report candidate counts without aiming for a quota.

## Verify the candidate with a second read

1. Write down its trigger, required outcome, and a valid change that the rule would allow.
2. Follow the boundary from the declaration to its consumers, a relevant test, or the configuration that applies it. Check that each citation supports the version, scope, or exception it is cited for.
3. Look for a separate prerequisite, alternate error branch, exemption, local override, or superseding decision. Merge duplicates that would flag the same change for the same reason. Record unresolved conflicts as coverage gaps.
4. State what the verifier can see. For example, a schema freshness check can bind the committed schema to generated output. Consumer compatibility requires separate evidence.

For a multi-step workflow, read who can produce each state and who may act on it. If validation may finish before an explicit publication decision, cite the validation outcome and the publication gate. A validated draft awaiting approval is a valid case the verifier must accept. For nearby API calls, inspect control flow and the receiver. A discard call in an early return and a publish call in the success path provide no evidence for a required call pair.

For flat ESLint configuration, read a rule's declaration and its containing `files` and `ignores` together. Check whether later matching blocks or imported presets affect the same rule. Record a scoped static declaration as evidence and leave runtime resolution open when the required inputs are unavailable. A rule disabled in tests can still be enabled in application code.

The [synthetic discovery benchmark](https://github.com/huyz0/autoreview/blob/main/benchmarks/discovery/README.md) includes expected candidates, valid exceptions, and false-positive traps.
