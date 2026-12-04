# React review checks

AutoReview's built-in React checks cover selected Hooks, state, rendering,
migration, browser input, and Testing Library behavior. Enable the source pack
or Next.js project comparison to add the checks below.

## Source rule pack

Copy `packs/react-review` into the reviewed repository, or use a trusted local
checkout of the pack. Register its directory with the existing rule pack
command.

```sh
autoreview rules packs add ./packs/react-review
autoreview rules packs validate ./packs/react-review
autoreview diff --static-only --changed-lines
```

The pack has nine checks with matching JavaScript JSX and TypeScript JSX rules.

| Area | Checks |
| --- | --- |
| Element content | Literal raw HTML with explicit JSX children, children on intrinsic void elements, and direct HTML nesting that the browser parser rewrites. |
| Identity and props | Repeated explicit JSX prop names and matching literal keys on direct JSX siblings or explicit arrays written in JSX. |
| Form controls | Literal `value` with `defaultValue`, literal `checked` with `defaultChecked`, and a nonempty literal value on a file input. |
| Events | Selected native DOM event props assigned a proven non-function literal. |

The key check compares quoted strings and numeric literals with the same
spelling. Runtime key coercion, generated lists, and dynamic keys need
additional evidence.
Rules that depend on an effective intrinsic prop value skip ambiguous spreads
or same-name overrides where applicable. Use `--shadow` with pack registration
to collect findings in the suppressed report output.

## Native lifecycle and test checks

| Rule | Evidence |
| --- | --- |
| `react-effect-async-setup` | A resolved React effect Hook receives a proven async setup function. |
| `react-effect-non-function-cleanup` | A resolved effect setup directly returns a non-function literal. |
| `react-effect-observer-not-disconnected` | The setup constructs and starts a known browser observer, retains ownership, and has no recognized teardown or opaque use. The check accepts immutable aliases and defers when the observer callback can access the observer directly. |
| `react-dom-render-after-root-unmount` | Consecutive statements create, unmount, and render the same immutable root from `react-dom/client`. |
| `testing-library-unobserved-async-query` | A resolved Testing Library async query or wait is discarded directly. This includes supported named imports, `screen`, and `within` queries. |

Use the configured [React Hooks ESLint rules](https://react.dev/reference/eslint-plugin-react-hooks)
for ordering, dependency lists, and render purity. Component libraries can use
their existing JSX accessibility linting and browser accessibility tests.
Use browser or component tests to exercise focus, hydration, and async result
ordering. These behaviors depend on rendered output or timing.

## Next.js client boundary comparison

In `.autoreview/config.yaml`, list the directories of the Next.js applications
to review. Use `'.'` for a Next.js package at the repository root.

```yaml
artifactChecks:
  reactNextApplications:
    - apps/storefront
    - apps/account
```

A selected package must directly declare `next`. A source, `package.json`, `pnpm-workspace.yaml`, or
`tsconfig.json` change triggers a comparison between the merge base and the
head. AutoReview uses each app’s source files to find explicit `use client` modules
within the app and in reachable workspace packages. It follows resolved local
runtime imports and re-exports, including extensionless JavaScript imports,
supported TypeScript aliases, and workspace exports. It reports a newly reachable
`import 'server-only'` with its import chain, including in changed-lines
mode if the client module stays unchanged. Type-only imports are excluded,
and module-level `use server` files terminate traversal.

The check models literal static imports and the local resolver's supported
configuration. Custom bundler aliases, package export conditions, inherited
TypeScript path maps, dynamic imports, emitted code, and effective route
reachability need a matching Next.js build. Changed manifests and TypeScript
config files shown as related evidence are resolution inputs. The report
identifies the resolved import chain and the server-only marker separately.
Scan budgets report incomplete coverage for work that exceeds the bounds.

[Plan and coverage inventory](react-review-plan.md)
