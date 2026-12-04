# React review plan

The Spring review established a sequence worth using for React. Start with source
checks, compare the affected application across the diff, and use replay and CI
to verify behavior that requires a repository or runtime.

## Deliverables

| Milestone | Deliverable | Acceptance evidence |
| --- | --- | --- |
| Source rules | An opt-in React pack for proven JSX prop and children conflicts. Keep the existing hook, lifecycle, localization, and web-security rules available. | Register the pack through the standard CLI. Validate both JSX grammars with positive and clean cases. |
| Affected applications | A project-aware comparison for explicitly configured Next.js packages. Resolve runtime imports from client boundaries into local modules, including reachable workspace sources. Compare the merge base with the head after source, manifest, or TypeScript config changes. | A changed shared module, a config-only retarget, and a removed mapping can cause a finding on an unchanged client module. Unchanged violations stay quiet. |
| Verification | Exercise normal CLI reports, `--changed-lines`, and available pinned listener replays. Run AutoReview on the delivery diff and resolve actionable review findings before merge. | Record exact test and replay outcomes and GitHub checks in the PR. |

## Coverage and evidence

| Area | Existing AutoReview coverage | Extension and evidence needed |
| --- | --- | --- |
| JSX and forms | Unstable JSX keys and selected component identity checks. | Pack checks for conflicting literal controlled/default props and literal children with raw HTML. The pack also covers matching literal sibling keys, duplicate JSX props, void-element children, parser-rewritten nesting, file input values, and literal DOM event handlers. Form submission, focus, and reset semantics need rendered evidence. |
| Hooks, effects, and state | Selected hooks in loops, timer and listener cleanup, same-state setters, stale prop snapshots. | Use React's ESLint rules for ordering, purity, and dependencies. Native effect contracts catch async or literal-returning setup and observer leaks with local ownership. Test stale responses and remounts with real effect scheduling. |
| Client/server boundaries | Local web import resolution and narrow browser data-flow checks. | Detect static runtime paths from `use client` to an explicit `server-only` import. Model framework entry points, conditional exports, code splitting, and additional bundler config only with matching resolver evidence. |
| Builds and migrations | npm package checks and selected React and React DOM migration advisories. | Use package-manager lockfile output to establish React/React DOM compatibility, peer dependencies, and duplicate runtimes. Use the configured compiler and production build for version-specific errors. |
| Routing, SSR, and hydration | Selected React Router findings. | Track versioned route definitions and loaders. Use production builds and browser tests for deep links, SSR, hydration, errors, and redirects. |
| Data fetching and state libraries | Generic fetch and promise checks. | Resolve a library's query and mutation APIs before comparing cache keys, invalidation, optimistic rollback, and tenant scope. Test ordering and retry behavior. |
| Accessibility and localization | Selected JSX accessibility patterns and path-scoped localization policies. | Use JSX linting and browser accessibility checks. Review keyboard behavior, focus recovery, translations, and accessible names with rendered evidence. |
| Testing, security, architecture, and performance | Testing Library checks, limited browser-input and rendering flows, and configurable architectural boundaries. | Use server-side access tests, production bundles, representative browser timings, and labeled regression cases. A specialist can assess authorization intent, user-facing failure modes, and the adequacy of the tests. |

## Analysis design

- Make project analysis opt-in by directory. Use the package's direct Next.js
  declaration as framework evidence and the existing web resolver for local
  runtime edges. Resolve each revision independently.
- Treat only a module-level directive prologue as a client or server boundary.
  Stop at a module-level `use server` boundary. Ignore type-only imports and
  exports. Use an explicit side-effect import of `server-only` as the sink.
- Compare each client entry and reachable marker pair across revisions. Report
  newly reachable pairs with the import chain and the marker. Renames can
  produce a new path identity.
- Bound source discovery and per-entry traversal. Emit an analysis coverage
  issue if a configured graph exceeds the budget. Keep the source rule pack
  independent from framework discovery.
- Verify direct, transitive, shared-package, alias, cycle, independent-app,
  config-only, and clean paths. Keep analyzer findings and LLM judgments
  independently reproducible. Qualify future merge-gate rules with labeled
  historical and clean controls.

Next.js boundaries follow the framework's module conventions. Browser
authorization, hydration, and runtime behavior need their own evidence.
[Next.js server and client components](https://nextjs.org/docs/app/getting-started/server-and-client-components)

[React review setup](react-review.md)

## Further coverage

- Use configured lint results for broader Hooks, accessibility, and ecosystem
  conventions. Match external tool versions to the project and preserve their
  rule identifiers.
- Extend native lifetime analysis to conditional observer cleanup and other
  resources where setup, ownership, and release can be resolved to the same
  instance. Include teardown through helpers and intentional ownership
  transfers in the clean controls.
- Add version-aware router, package, and render adapters when CI can supply the
  effective module graph, dependency versions, or production output. Prioritize
  route regressions, React/React DOM compatibility, and client bundle boundaries.
- Exercise stale responses, mutation rollback, keyboard behavior, and
  hydration in browser or component tests. Use repository policy and
  executable evidence for authorization, cache freshness, and performance.
