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

The pack checks literal `value` with `defaultValue` on native form elements,
boolean `checked` with `defaultChecked` on native inputs, and a literal
`dangerouslySetInnerHTML` value alongside explicit JSX text or element
children. The pack has matching JavaScript and TypeScript JSX rules. Dynamic
values, prop spreads, and custom components require further evidence. Use
`--shadow` with pack registration to evaluate findings without publishing
them in the main findings list.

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
