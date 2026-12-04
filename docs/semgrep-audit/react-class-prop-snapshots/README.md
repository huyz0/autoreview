# React class prop snapshots

The pinned `typescript/react/best-practice/react-props-in-state.yaml` rule, ID `react-props-in-state`, covers React class state populated from `this.props` and hook state populated from props. Both raw JSX and TSX fixtures at `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2` have positive markers on lines 4, 24, 63 and 69. The class pattern excludes state slots beginning with `initial` or `default`. The pin can match a prop passed through a transformation and has no requirement that the copied state reach render. [Pinned definition](https://github.com/semgrep/semgrep-rules/blob/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/typescript/react/best-practice/react-props-in-state.yaml) [Pinned JSX](https://github.com/semgrep/semgrep-rules/blob/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/typescript/react/best-practice/react-props-in-state.jsx) [Pinned TSX](https://github.com/semgrep/semgrep-rules/blob/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/typescript/react/best-practice/react-props-in-state.tsx)

## Archived baseline

The archive from `aa5562c4d3af099f89951b751400adec3de25458` has SHA-256 `430e5410101baf398d95f1a687b26afe70866d105f02886192418d7de0be4cc9`. The all-native and exact `react-props-in-state,react-prop-state-stale-snapshot` runs report no mapped finding on the exact raw fixtures or authored class controls. A separate copy of each pinned fixture with one explicit React import added reports the existing hook rule on line 64, the raw line 63 positive. The archive's typed hook path checks React hook provenance, prop identity, absent updater usage and a direct JSX child read. It leaves the transformed hook initializer at raw line 69 quiet.

The raw React class constructors omit `super(...)` and lack React import provenance. Import augmentation fixes provenance alone. The first raw class destructures its state and uses the value in an attribute expression. The second transforms the prop before state storage and renders it in an attribute expression. Those class cases need additional proof beyond the chosen class slice. React documents constructor initialization using `super(props)`, direct state fields, and the opt-in convention of naming intentionally initial-only inputs with `initial` or `default`. `PureComponent` shares these APIs while shallowly comparing props and state. [Component](https://react.dev/reference/react/Component#constructor) [PureComponent](https://react.dev/reference/react/PureComponent) [React state guidance](https://react.dev/learn/choosing-the-state-structure#don-t-mirror-props-in-state)

```sh
python3 /workspace/audit-runtime/supervise.py --timeout 55 -- \
  python3 docs/semgrep-audit/react-class-prop-snapshots/replay.py \
  /workspace/audit-runtime/verified-clis/main-reconciliation-focused-aa5562c4 \
  /workspace/semgrep-rules --receipt /tmp/react-class-prop-baseline.json
```

Pass `--candidate-sha256 <binary-sha256>` with the exact newer CLI to require the three class findings and their related prop expressions and rendered members, alongside the unchanged two bound hook findings. Each archive run reports one independent `typescript-factory-promise-unobserved` coverage skip because the typed promise source is unconfigured. The supervised replay took 3.930 seconds, with 41 zombies before and after and zero adopted children. Review is static and the React files are never executed.

## Candidate boundaries

| Stock React owner | Initialization anchor and related prop | Related direct JSX child |
| --- | --- | --- |
| TypeScript namespace `React.PureComponent<Props, State>` | `fields.tsx:7`, `this.props.heading` | `fields.tsx:10`, `this.state.snapshot` |
| JSX named import alias of `Component` | `constructors.jsx:6`, `incoming.title` from the same parameter passed to `super(incoming)` | `constructors.jsx:10`, `this.state.display` |
| JSX default import property `React.Component` | `constructors.jsx:17`, `this.props.subtitle` after `super(props)` | `constructors.jsx:21`, `this.state.display` |

The first candidate requires one data-state initialization and one ordinary render method on a stock bound React class. It can prove a literal initial state slot populated directly from stable props and subsequently read as a JSX child in the returned tree. The constructor form requires a direct `super` call with the same parameter followed by the state assignment. `intent.jsx` covers intentional initial/default snapshots, live-prop rendering, edited state, both lifecycle synchronization patterns, reassigned constructor props and direct state mutation. `provenance.jsx` covers local, unbound and lexically shadowed class bases.

`deferred.jsx` keeps transformed initializer values, destructured render reads, JSX attribute reads and state object spreads quiet. Additional class members may alter initialization or update behavior and require additional ownership analysis. Absence of these signs supports a stale-state risk when props change on the same mounted instance. It cannot prove that the parent changes the prop or intends the later value to take effect.
