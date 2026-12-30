# autoreview rule DSL reference

All examples below are real rules from this repo's own `crates/core/rules-builtin/`
(or the equivalent path in whatever repo you're working in, if autoreview
rules are vendored there) — copy the shape, not just the idea.

## Contents

- [Fields common to every rule](#fields-common-to-every-rule)
- [Category taxonomy](#category-taxonomy)
- [`kind: pattern` (default)](#kind-pattern-default)
- [`kind: taint`](#kind-taint)
- [`kind: threshold`](#kind-threshold)
- [`kind: call-sequence`](#kind-call-sequence)
- [`semantic: true`](#semantic-true)
- [Rule pack layout](#rule-pack-layout)
- [Validation requirements](#validation-requirements)

## Fields common to every rule

```yaml
id: go-example-rule-id       # unique across loaded rules; use a project prefix for custom rules
language: Go                 # Go | Java | Kotlin | JavaScript | TypeScript | Tsx | Rust | Python
category: correctness        # see taxonomy below
severity: warning            # error | warning | info
kind: pattern                 # pattern (default, omit if pattern) | taint | threshold | call-sequence
semantic: false                # optional, default false — see semantic: true below
message: "..."                # shown to the reviewer; see per-kind notes on {placeholder} support
note: "..."                   # optional longer explanation with a concrete fix
metadata:                     # optional
  cwe: ["CWE-78"]
  owasp: ["A03:2021"]
  confidence: HIGH            # HIGH | MEDIUM | LOW
  references:
    - "https://cwe.mitre.org/data/definitions/78.html"
```

`autoreview rules packs validate` checks for duplicate IDs within one pack.
Registration also checks the built-in catalog and loaded packs. During
review, built-in IDs take precedence, followed by packs in configuration
order. A conflicting pack is skipped and reported. The
`__autoreview_tsx__` prefix is reserved for generated TypeScript variants.
`language`, `category`, `severity`, and `message` are required. `kind`
defaults to `pattern`.

Use `message` to say what triggered the finding and why it matters at the
matched code. Put the longer explanation in `note`. Give a concrete case
and a fix that preserves the caller's intent, including any precondition
that affects the choice of fix. For shared families, write the common
explanation once and override it when the fix differs by language.

## Category taxonomy

Four categories are actually in use across this codebase's ~200 builtin
rules — pick the closest fit, don't invent a fifth:

- **`security`** — an exploitable weakness (injection, XXE, SSRF, weak
  crypto, prototype pollution, ...).
- **`correctness`** — a real bug or a path that produces wrong behavior
  (unreleased lock, nil dereference, self-comparison, ...).
- **`design`** — a structural smell (god class, utility class with a public
  constructor, layer-import violation, ...) — not wrong, but worth a second
  look.
- **`performance`** — a real cost (object allocation in a loop, nested
  linear search, N+1-shaped access, ...).

## `kind: pattern` (default)

Native ast-grep syntax under `rule:`, handed to the `ast-grep` subprocess
unchanged — this is the only kind where `rule:`/`constraints:` mean exactly
what they'd mean in a raw ast-grep config. Use for a syntactic match with no
dataflow or call-ordering question attached.

TypeScript patterns run in both grammars. Set `typescriptOnly: true` for
patterns that require syntax TSX cannot parse, such as angle-bracket assertions.

Use `language: Python` for Python pattern rules. The engine dispatches
`.py` and `.pyi` files to ast-grep.

Use `language: Ruby` for Ruby pattern rules. ERB templates use the
template analyzer and need fixtures that preserve both markup and Ruby output tags.
Use `language: Php` for PHP syntax patterns. Use structural nodes and
fields for PHP calls and operands, with a `<?php` header in fixture files.

Use `language: CSharp` for C# syntax patterns. Include positive and clean
controls for import scope and local type shadowing when matching .NET APIs.

Use `language: C` for C syntax patterns on `.c` files. Check argument
roles and same-named macros or local callables before treating a match as a
standard-library call.

Use `language: Elixir` on `.ex` or `.exs` files and include pipe, alias,
and same-name module controls for library-call patterns. Use
`language: Solidity` on `.sol` files and include the contract or function
context when parsing expression patterns.

For Rust, qualify standard-library and crate API paths in patterns where
an unqualified name could refer to a different type. Add negative fixtures
for nearby valid uses, such as retaining an owner or checking a child
process's exit status.

```yaml
id: javascript-command-injection-concat
language: JavaScript
category: security
severity: error
message: A shell command built via string concatenation and passed to
  `child_process.exec`/`execSync` is vulnerable to command injection —
  `exec` always runs its argument through a shell. Use `execFile`/`spawn`
  with a separate argument array instead, which never invokes a shell.
metadata:
  cwe: ["CWE-78"]
  owasp: ["A03:2021"]
  confidence: HIGH
rule:
  any:
    - pattern: exec($CMD)
    - pattern: execSync($CMD)
    - pattern: $CP.exec($CMD)
    - pattern: $CP.execSync($CMD)
constraints:
  CMD:
    regex: '".*"\s*\+'
```

`$UPPER_CASE` names are ast-grep metavariables (match anything, bind it for
reuse); `$$$NAME` matches a variadic list of nodes. `any:`/`all:`/`not:`
compose sub-rules. `constraints:` narrows what a metavariable is allowed to
match (here: `CMD` must look like string concatenation).

## `kind: taint`

Source → sink dataflow: does a value that originates at a `sources` call
reach a `sinks` call without passing through a `sanitizers` call first? This
needs real interprocedural tracing (`crates/dataflow`), not something a bare
`pattern` rule can express.

Supported source languages are Go, Java, Kotlin, JavaScript, TypeScript,
TSX, Rust, Python, and Ruby. Python taint rules run within function bodies in
`.py` files. Use source and sink patterns for resolved call names. A
Python source can also use `read` or `readRegex` for a resolved member read.
For Ruby Rails reflection calls, use `taintedReceiver: true` to match taint
on the receiver. This selector stands on its own. Add `receiverPropagators`
to a rule to preserve receiver taint through its listed call results.
Go sources can use `go-http-request-query-get` for `URL.Query().Get` and
`go-http-request-form-get` for `Form.Get` or `PostForm.Get` on a resolved
`*net/http.Request` parameter. Use
`provenCall: go-strconv-atoi` as a sanitizer for the first result of the
resolved standard-library conversion. A `provenCall` entry selects one
analyzer-supported call shape and stands on its own. A Go source can use
`provenRead: go-lambda-api-gateway-body` for the `Body` field of a typed
API Gateway event parameter in a locally registered Lambda handler.
Use `provenCall: go-template-parse` with `argPositions: [0]` for template
source passed to a proven standard-library HTML or text template.
Go SQL sinks can select
`go-database-sql-query` with `argPositions: [0]` or
`go-database-sql-query-context` with `argPositions: [1]` for typed
`*sql.DB` and `*sql.Tx` receivers.

`read: python.string.dynamic` models string construction from variable
operands. It covers supported interpolation, formatting, concatenation and
string append shapes in function bodies and at module scope.
Use `parameter: flask-route` for named string parameters on resolved Flask
route decorators. Use `parameter: aws-lambda-event` for Python and Ruby
handlers bound by a local AWS SAM template. Ruby seeds only the declared
`event:` keyword in the resolved handler method. Ruby taint rules use
`argPositions` for sink operands and resolved constant call targets such as
`Marshal.load`.
Ruby rules can use `read` or `readRegex` for resolved Rails sources. The
available read names are `rails.params`, `rails.cookies`, and
`rails.request.env`.
Ruby sinks can use `argKeywords` for simple keyword labels, with
`whenKeywords` for literal Boolean options. `argumentShape: scalar`
skips known aggregate values. Rails `render` also recognizes options
from a trailing literal hash, keeping template selectors separate from
response data and locals.
Use `parameter: django-request` for request data on a resolved Django
`HttpRequest` or Django REST Framework `Request` annotation, or the
first argument of a function registered in a resolved Django URL pattern.
The source covers selected request fields and host or path readers.
Use `parameter: pyramid-request` for selected client-controlled fields on
a Pyramid `Request` annotation or a resolved `view_config` function.
`pyramid.request.response.html_body` identifies a modeled assignment to a
request's HTML response body.
`argPositions` selects zero-based positional arguments. Python sinks can
also use `argKeywords` to select named arguments and `whenKeywords` to
require literal Boolean options, such as `whenKeywords: {shell: true}`.
When both selectors are supplied, a match can come from either. A sink
with neither selector examines all arguments.
For APIs that use the first item of a sequence as the command, set
`argumentShape: first-sequence-element`. A direct list or tuple is projected
to that item. Use `argumentShape: scalar` to exclude direct list and tuple
arguments at a scalar-only parameter. Unresolved values keep their original
taint.

Use `argumentShape: unbound` when a Python API model can prove that an
argument contributes data inside a fixed structure. The analyzer checks the
whole argument when it has no such proof. DynamoDB legacy filter mappings
use this option to distinguish comparison values from attribute and operator
selection.

For Python SAM handlers, `aws.lambda.proxy_response.html_body` models the
body value in a returned proxy response with a proven HTML content type.
The synthetic sink receives that value as argument zero and fires only
when control reaches the return.

Use `language: TypeScript` for rules shared by TypeScript and
TSX. Use `language: Tsx` for TSX-only rules.

```yaml
id: go-command-injection-taint
language: Go
category: security
severity: error
kind: taint
semantic: true
message: "`{tainted_arg}` reaches `{sink_call}` with an unsanitized value from an HTTP form field"
sources:
  - call: FormValue
  - call: PostFormValue
sinks:
  - call: exec.Command
  - call: exec.CommandContext
  - call: syscall.Exec
  - call: syscall.ForkExec
  - call: exec.Cmd{Path}
sanitizers: []
```

`message` supports `{tainted_arg}`/`{sink_call}` placeholders, filled in
per finding. `sanitizers` (often empty, as above — the engine still tracks
data through unrelated calls even with none) lists calls that neutralize the
taint if the tainted value passes through them first, e.g.
`- call: filepath.Clean` for a path-traversal rule.

## `kind: threshold`

A single numeric metric compared against a fixed bound — no `rule:` block
at all, since there's no pattern to match, just a computed number per
function/class/file.

Registering a threshold rule changes that metric for the repository.

```yaml
id: utility-class-public-constructor
language: Java
category: design
severity: warning
kind: threshold
metric: utility-class-min-static-methods
threshold: 2
message: "Utility class with a public constructor"
```

Metrics already wired up (pick one of these — a new metric name needs a new
implementation in `complexity.rs`, not just a YAML file, so don't invent
one): `cyclomatic-complexity`, `cognitive-complexity`, `deep-nesting`,
`long-method`, `long-parameter-list`, `too-many-returns`, `large-switch`,
`god-class`, `rust-god-module`, `complex-interface`, `data-class-min-accessors`,
`utility-class-min-static-methods`.

## `kind: call-sequence`

A boolean "pending" fact along a CFG path: after calling `after`, was
`unless` called before either `before` or (if `checkBeforeReturn: true`) a
`return`? Use for must-follow/must-precede conventions across statements —
lock/unlock, open/close, a required check before use.

The call-sequence engine runs on Go, Java, Kotlin, JavaScript, TypeScript,
TSX, and Rust. Rules inspect calls and explicit return
statements within one function. A Go function with a `defer` still gets
`before` checks. Its return checks are skipped because deferred effects
are not represented in the control-flow graph.

Rust models simple bindings, assignments, calls, branches, loops, and
explicit, implicit, and `?` returns within a function. Functions using
unsupported control flow such as `match` or `let ... else` are skipped.
Call names are syntactic. Closure and macro bodies, type resolution, and
destructor effects are outside the model. Use explicit cleanup calls for
call-sequence rules.

```yaml
id: java-unreleased-lock
language: Java
category: correctness
severity: error
kind: call-sequence
message: "A `Lock` was acquired but this path returns without releasing it — ..."
after:
  - call: lock
unless:
  - call: unlock
checkBeforeReturn: true
```

Another real shape — `before:` instead of (or alongside) `checkBeforeReturn`,
for "must happen before this specific other call", not just "before
returning":

```yaml
after:
  - call: newInstance
unless:
  - call: setFeature
  - call: setExpandEntityReferences
before:
  - call: parse
```

### Track a collection entry

Use `identity` when a function must remove the same entry it registered.
At a branch join, an entry stays pending if any incoming path leaves it
registered. `before` checks the entry used by the trigger call.
`checkBeforeReturn` checks pending entries when the function returns,
throws on a modeled path, or reaches the end of its body.

```yaml
id: pending-request-cleanup
language: TypeScript
category: correctness
severity: warning
kind: call-sequence
message: "Remove {key} from {collection} before {trigger_call}."
after:
  - callRegex: '^pending[.]register$'
unless:
  - callRegex: '^pending[.]remove$'
checkBeforeReturn: true
identity:
  receiver: true
  keyArgument: 0
```

`receiver: true` selects the collection in `pending.register(key)`. To
check helper calls such as `register(pending, key)` and
`remove(pending, key)`, use `collectionArgument: 0` and `keyArgument: 1`.
Argument positions start at zero and apply to every call named by the
rule. Select either the receiver or a collection argument, and use
different positions for the collection and key when both are arguments.
The message can include `{collection}`, `{key}`, and `{trigger_call}`.
A finding links to the registration line.

Use a scoped rule for an explicit cleanup contract, such as a pending
request registry. The engine follows local and parameter bindings, direct
copies, and simple reassignments along each path. Keys can also be simple
string, decimal integer, or boolean literals. Assigning a new value does
not change the identity of an entry already registered through the old
value. A receiver pattern can match the name at the call site or the
original binding name.

Java, Kotlin, JavaScript, TypeScript, and TSX route explicit throws and
possible exceptions from modeled call and construction expressions through
`catch` and `finally`. Standalone `await` calls also have a rejection path.
Calls named by the rule are treated as atomic events. Typed catches use
syntactically known throw types and broad handlers. When a typed handler
may or may not catch the exception, both routes remain possible.

In Go, direct `defer pending.Remove(key)` or `defer remove(pending, key)`
captures the pair when the defer is scheduled. An inline zero-argument
deferred closure reads its captures at exit and can make conditional
removals. Deferred actions run in reverse scheduling order, on the paths
that scheduled them. Earlier `before` calls still see pending entries.

Keyed rules follow direct calls to uniquely resolved synchronous helpers.
The analyzer binds positional arguments to parameters, tracks returned
collections and keys, and carries pending entries back to the caller.
When a helper registers an entry, the finding includes its original file
and line. An eligible helper can also be used in a direct Go `defer`.

Cross-file lookup follows repository-local imports. It supports Go
package calls and aliases within the root module, relative JavaScript and
TypeScript imports, Java static imports and class-qualified static calls,
Kotlin top-level imports and aliases, and ordinary Rust modules and
`use` aliases. A direct helper result can initialize or reassign a
binding. Return paths can yield different keys, and fresh allocations
from repeat calls retain separate identities.

Supported loops include `while`, ordinary `for`, and common iteration
forms such as Go range, Java enhanced for, JavaScript and TypeScript
for-of, Kotlin for-in, and Rust for-in. The analyzer distinguishes the
current iteration's keys from earlier keys. It follows unlabelled
`break` and `continue`, including cleanup in crossed `finally` blocks.

Helper resolution is syntactic and follows dependencies from reviewed
files. Package-manager aliases, re-export chains, callbacks, recursive
calls, dynamic dispatch, and nested computed arguments have limited or
no coverage. The analyzer bounds dependency files, call depth, loop
states, and deferred actions. It can skip cases involving unresolved computed keys, shadowed
names, complex writes, labelled jumps, and heavily nested paths.
Exception coverage is limited to modeled operations and catch types.
A pair represents membership, so repeated registration of the same pair
still takes one removal. Native collection writes such as Go map indexing
are outside this call-based DSL.

### Require a result or finish an owned handle

A `contract` block selects known APIs by package, module, or class. It replaces `after`, `before`, `identity`, and
`checkBeforeReturn`. Contracts use the same control-flow graph as keyed
cleanup.

```yaml
id: example-zip-writer-lifecycle
language: Go
category: correctness
severity: warning
kind: call-sequence
message: "Close the ZIP writer to finish the archive directory."
contract:
  mode: must-complete
  import: archive/zip
  methods: [NewWriter]
  borrows: [Create, CreateHeader]
unless:
  - call: Close
```

`must-complete` opens an obligation on the value returned by an acquisition.
Aliases and resolved helpers carry that same obligation. An `unless` call
completes it only when called on that handle. A direct return from the analyzed
owner transfers the obligation to its caller. At an exit with a pending
obligation, the finding links to the acquisition. The optional `borrows`
list names receiver methods known to leave ownership with the caller.
Unmodeled calls that receive the handle may transfer ownership. The analyzer
skips callables with unsupported field, indexed, or channel writes, and
Go tuple returns. Use this mode
when the acquisition returns one handle directly and a completion call
satisfies its contract.

Use `mode: must-use` for APIs such as `os.Rename` whose result carries an
error. API contracts require `import` and a nonempty `methods` list. It checks
bare call statements, explicit wildcard assignments, and assigned results
that no reachable path reads. Reassignment replaces the value on that path.
The analysis follows copies through locals and statically named fields of
fresh, nonescaping objects and structs. It matches a field read to the
same receiver and field name.

For a local closure with known call sites, the analysis follows reads and
writes in its body when the closure runs. Returning a captured value passes
it to the caller, where it can be read or discarded. Rust `move` closures
capture the value at creation. Escaped callbacks, dynamic receivers, and
objects with unknown accessors count as possible uses. A directly awaited
web promise satisfies the contract. Omit `unless` and `borrows` for this mode.

Experimental typed sources use `source` instead of API names. A Go `must-use`
contract may specify `source: typed-go-error` to use independently verified
single-`error` results and error positions in supported multi-result calls. It
requires a trusted configured Go evidence probe
and reports unavailable or unmodeled analysis; it does not cover every Go
package or result shape. A TypeScript or TSX contract may use
`source: typed-promise-factory` for verified factory-created promise calls.
Do not mix a typed source with `import`, `methods`, or `borrows`.

Go matches explicit package imports. Java matches explicit class imports and
fully qualified calls in supported top-level types. Kotlin and Rust also
recognize directly imported members and aliases. Web rules resolve named
and namespace ES imports, including Node builtin default imports, and run on JavaScript, TypeScript, and TSX. Type-only
imports supply no runtime binding. Dot imports, wildcard imports, CommonJS
bindings, and dynamic dispatch are outside the contract resolver.

For a web `must-complete` contract, `acquireAwaited: true` opens the
obligation only after a direct await of the acquisition. Set
`completeObserved: true` when completion returns a promise. An await or a
direct return of that promise then discharges the obligation. Web constructor
calls can acquire handles. Callables using automatic resource management
are skipped when the engine cannot model the teardown.

A Rust completion selector can use `unless: [{call: await}]` for a
returned future or task handle. Awaiting the acquisition inline or awaiting
a tracked handle satisfies this contract. The same control-flow limits as
keyed cleanup apply.

## `semantic: true`

Independent of `kind` — marks a rule as syntactically precise but
semantically approximate (no real type resolution or dataflow backing the
match), so every finding it produces automatically gets a Stage 3.5
cheap-LLM confirmation pass before being trusted, regardless of category or
severity. Set it whenever the match could plausibly be a false positive a
human would catch in half a second (e.g. a nested-loop-looks-like-linear-search
heuristic) — not required for a `pattern` rule that's exact by construction
(a literal syntactic anti-pattern like `$X == $X`), but common on `taint`/
`call-sequence` rules since those are inherently approximate without full
type information.

## Rule pack layout

A rule pack is a directory with a manifest plus one YAML file per rule,
organized by convention (not enforced) as `<language>/<category>/<id>.yml`:

```
my-rules/
├── rulepack.yaml
└── go/
    └── security/
        └── go-hardcoded-secret.yml
```

`rulepack.yaml`:

```yaml
id: acme-security
version: "1.0.0"
description: Acme's internal security conventions
```

## Validation requirements

`autoreview rules packs validate <path>` checks, per rule file, exactly
this (nothing more, nothing you need to guess):

- `id` is present and non-empty, unique within the pack.
- `kind: pattern` (or omitted): a `rule:` block is present.
- `kind: taint`: a `sinks:` list is present (non-empty).
- `kind: threshold`: `metric:` and `threshold:` are both present.
- `kind: call-sequence` without a contract: `after:` and `unless:` are both present and
  non-empty (`before:`/`checkBeforeReturn` aren't checked up front — at
  least one of them still needs to be set for the rule to ever actually
  fire, but that's on you to get right, same as picking a real `metric:`
  name for `threshold`).
