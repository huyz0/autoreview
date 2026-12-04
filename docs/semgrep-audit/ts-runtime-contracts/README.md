# TypeScript runtime API contracts

Four pinned definitions declare both JavaScript and TypeScript support. This fixture-only batch separates a performance finding with a measurable loop bound from runtime compatibility, module-loading cost, and dependency lifecycle policies. Semgrep pin: `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`.

The archived test-built baseline is checkpoint `e74c388fd1a334bb4be7911f298009635ac1d2d9`. Its executable SHA-256 is `1ede733adc76b6428b531ff33f13b06edf89b4e23f27faf4906e25587278f583`.

Run with the test-built CLI, pinned checkout, ast-grep on PATH, and `AUTOREVIEW_TYPESCRIPT_MODULE` set to the installed TypeScript compiler package for static analysis. The script creates separate repositories for the unmodified pinned paths, byte-identical TypeScript transpositions of the JavaScript inputs, and authored controls. It does not run any of the fixture code, load fixture dependencies or emit application JavaScript. The optional `--candidate-zlib` switches only the three proposed supplemental zlib expectations.

```sh
python3 replay.py /path/to/autoreview /path/to/semgrep-rules \
  e74c388fd1a334bb4be7911f298009635ac1d2d9 --receipt baseline.json
```

## Exact baseline matrix

| Pinned definition and rule | Exact mapping and pinned result | Residual applicability |
| --- | --- | --- |
| `javascript/lang/best-practice/zlib-async-loop.yaml` · `zlib-async-loop` | `javascript-zlib-large-callback-loop` reports 7 for both pinned `.js` and transposed `.ts`. Pinned positive 12 and clean 17, 21 are quiet. | At line 12 the callback runs only three times. The pinned generic loop matcher does not require high simultaneous fanout. Native checks a stock callback method, a simple counted loop with at least 30,000 iterations and a recognized signature. |
| `javascript/lang/best-practice/lazy-load-module.yaml` · `lazy-load-module` | No mapped ID. Pinned nested `require` at 6 and top-level clean 2 stay quiet in both forms. | A nested binding alone does not establish a performance problem. Module initialization is normally cached per resolved file. Proven synchronous first load on a latency-sensitive or budgeted path is a narrower claim than banning lazy imports. |
| `javascript/lang/correctness/no-replaceall.yaml` · `no-replaceall` | No runtime-compatibility ID. Pinned positive 3, 7 and clean 5, 9 remain quiet in both forms. The original sketches reuse one binding and leave input names undeclared, while authored cases use valid typed receivers. | The availability of standard `String.prototype.replaceAll` depends on deployment and polyfills. The adjacent string-discard rule verifies a different defect. The upstream literal-pattern boundary omits some real compatibility failures while also matching calls on modern runtimes. |
| `typescript/lang/best-practice/moment-deprecated.yaml` · `moment-deprecated` | No mapped ID. Pinned module imports at 2, 4, 6, 8 and alternative dependency import at 11 stay quiet. | Pinned named import forms are schematic. The published Moment 2.30.1 declaration uses `export = moment`. The authored TypeScript default import uses interop, named dependencies live in a package declaration, and a same-named local module stays distinct. Maintenance mode supports a migration policy for selected packages, not a defect claim by itself. |

## Controls and narrow improvement

- `compression.ts` reports the stock namespace call at 7 and the direct named-import alias at 60. It misses the numerically equivalent separator at 13, the immutable local bound at 20, and the documented callback overload with plain literal options at 26. Keep the unknown parameter at 32, 29,999 iterations at 38, three-element loop at 40, deliberately sequential awaited work at 47, and shadowed callback at 54 quiet. The 30,000 threshold is documented example evidence for large fanout. It is not a throughput or memory guarantee.
- `legacy/labels.ts`, `current/labels.ts` and `polyfilled/labels.ts` use typed strings, preserve consumed return values, and include an unrelated object method of the same name. The only native hits are `typescript-discarded-string-transformation` at 6, 6 and 7. Engines in the synthetic package declarations provide explicit comparison inputs but are not proof of production by themselves. In a compatibility policy, require a selected runtime, a proven string receiver and no applicable polyfill. The TypeScript `target` and `lib` options control emission and types; neither proves deployed built-ins.
- `loaders/loaders.cts` compares preloading at 3, a nested synchronous load at 10, an optional CLI load at 16, asynchronous import at 21 and a parameter-shadowed `require` at 26. Both dependencies and call-site role matter. A useful performance advisory needs an explicitly scoped hot request or measured cold-load budget, while preserving cold-path or optional dependency intent.
- The maintenance fixture distinguishes an external `moment` package from `dayjs` and a same-named local module. A repository-owned migration rule can key off a proven external module plus an explicit package scope and modernization policy. The upstream fixture and native rules provide no basis for selecting the replacement or migration deadline.

The concrete implementation opportunity is to share stable lexical ownership with a bounded local constant resolver, then interpret the API's actual signature and execution context. For zlib, support valid decimal separators, one provable immutable integral binding at first, and the recognized optional-options slot. Keep count, callback position and method owner independently proved. Keep noncanonical iteration, escaped variables, potentially mutated options and unbounded runtime inputs unresolved. For the remaining rows, an explicit selected policy or runtime is required before emitting a finding based on API presence.

## API sources

- Node's zlib API documents the callback overload with optional options, threadpool use, and a 30,000-job example of memory fragmentation. [Node.js zlib API](https://nodejs.org/api/zlib.html#zlibdeflatebuffer-options-callback) · [Threadpool usage and performance considerations](https://nodejs.org/api/zlib.html#threadpool-usage-and-performance-considerations)
- Node documents caching by resolved filename. Loading a nested module synchronously can affect cold latency, but it need not initialize the module on every call. [Node.js CommonJS module caching](https://nodejs.org/api/modules.html#caching)
- Node 15 introduced `String.prototype.replaceAll` in its V8 update. TypeScript's library and emission settings are separate from built-in runtime capability. [Node.js 15.0.0 release](https://nodejs.org/en/blog/release/v15.0.0) · [TypeScript target](https://www.typescriptlang.org/tsconfig/target.html) · [TypeScript lib](https://www.typescriptlang.org/tsconfig/lib.html)
- Moment documents maintenance mode and supports existing projects. Its declaration establishes the package export form used in these controls. [Moment project status](https://momentjs.com/docs/#/-project-status/) · [Moment 2.30.1 types](https://github.com/moment/moment/blob/2.30.1/moment.d.ts)

## Candidate replay

Candidate `d5797ce8` reports exact zlib anchors at 7, 13, 20, 26 and 60
in the authored TypeScript fixture. The shadowed bound stays quiet for
zlib and retains its separate loop-direction finding. Both pinned
language replays preserve their earlier exact anchor. Use
`--candidate-zlib` with the test-built CLI to assert the new locations.
