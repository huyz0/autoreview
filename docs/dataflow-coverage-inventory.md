# Dataflow coverage inventory

This inventory records paths that can make a clean dataflow review incomplete.
It does not claim that every unsupported construct has been catalogued.

The four Kotlin coroutine pattern rules also report
`callback_execution_unresolved` when a matched operation occurs inside a
lambda within a suspend function, except when direct literal invocation or a
contiguous chain of immutable local aliases followed by `.invoke()` proves it
immediate, and every enclosing lambda is also proved immediate. The finding is retained with reduced
confidence because the callback may execute inline or later. Replay and gates
exclude the affected rule's incomplete scope from verified results. This is
limited to existing pattern matches: it does not inventory unmatched syntax,
resolve callback identities, or classify other callback forms as immediate or deferred.
Alias tracking is limited to 32 subsequent statements, including comments;
reassignment, control flow, intervening calls, and bare-name invocation remain
unresolved.
An immutable local lambda with no other matching identifier in its enclosing
function is treated as uninvoked, including when it contains nested callbacks.
This conservative check counts same-named shadowed identifiers as uses and has
a shared per-file budget of 200,000 syntax nodes; exhaustion remains incomplete.

Result-use analysis checks partial observation for directly tracked local
results on bounded, acyclic paths with supported simple guards. It preserves
correlated, stable guards, so `const p = task(); if (flag) await p;` is
reported while a result both created and observed under the same guard stays
clean. Path-budget exhaustion is reported as `result_use_path_limit`.
Other cases, including loops, caught exceptions, closures, helper effects,
complex or unstable guards, and nonlocal storage, still use the older merged
liveness analysis and may miss a result observed on only one path. When a
local source is treated as used but cannot be proved observed before the
unsupported flow, `result_use_path_unmodeled` reports incomplete analysis.
The same warning can identify a locally tracked result or a direct result
passed as an argument to a resolved
helper that may leave its parameter unobserved, unless subsequent caller paths
prove the result is used. Helper guard values are not yet mapped to caller
arguments in general, so this is an incomplete-analysis warning, not a proven defect.
When a supported helper has one stable parameter guard and the caller passes a
literal boolean or a directly initialized, unreassigned boolean local, Java,
Kotlin, JavaScript, TypeScript, TSX, and Rust can
specialize that guard and report a definite unused result or establish that the
helper observes it. Go retains the warning because its predeclared boolean
names can be shadowed and that binding is not yet verified for this check.
For bounded acyclic callers with supported effects, the same helper guard can
also be correlated with a stable caller branch or alias. This can report a
discarded result on a proven path; unknown effects and unstable guards remain
incomplete. When such a helper returns a tracked result into a local binding,
supported paths also follow the returned value through copies, observation,
return, and reassignment. A locally assigned result no longer receives the separate
partial-observation warning when every reachable path is proved observed;
unobserved paths and exhausted path budgets do not receive that exemption.
Stable boolean alias chains are followed for up to 64 bindings. Writes or
mutable borrows anywhere in the chain prevent specialization, even when they
occur after an alias is copied. Longer chains and path-dependent assignments
remain incomplete.
This check does not cover every storage shape, helper chain, or expression.
Merely intersecting liveness sets would produce false positives for correlated guards.
Discarded conditional arms that reference a tracked binding are modeled when
the conditional test and arms are supported. An unsupported conditional can
also produce `result_use_path_unmodeled` when it may hide a local result use;
a call directly in an unsupported arm is reported separately.

| Condition | Current behavior | Evidence to report |
| --- | --- | --- |
| Changed or imported source cannot be read or parsed | Entry files report `source_unavailable`; cross-file call-sequence dependencies report `dependency_unavailable`. Go and Java/Kotlin candidate helper-summary scans report rule-scoped `summary_dependency_unavailable` or `summary_dependency_syntax_errors`. The Java/Kotlin helper package index parses candidate declarations: unavailable sources or directories produce `package_index_unavailable`, malformed declarations produce `package_index_syntax_errors`, and unsupported package names produce `package_index_unresolved`. Caller and same-directory helper package matching also use syntax; unsupported caller packages produce `entry_package_unresolved`. A file's package cannot safely be inferred from its path. The Git review path excludes absent diff paths only when the snapshot's HEAD confirms they were deleted. A failed Git check remains an entry warning. | Discovery still skips configured excluded directories and symbolic links. Import and other package extraction paths remain text-based, and legacy same-package summaries scan only the current directory. |
| Cross-file call-sequence discovery reaches its 64-dependency limit | The resolver stops loading sources. | Entry scope, limit, and whether an unvisited dependency remains. Do not warn merely because the queue contains already loaded duplicates. |
| Keyed lowering exceeds the finally-path copying limit | `keyed_flow` reaches zero and `Plan::new` declines the function. | File, function location, and affected call-sequence analysis. |
| Rust function contains control flow the lowerer cannot model | The lowerer skips the function body; review reports `unsupported_rust_control_flow` per applicable rule and replay treats the case as incomplete. | File, function location, and affected rule. Entry functions and imported helpers reachable through supported calls are included. |
| Keyed path exploration exceeds its state budget | The root analysis returns no result. | Root location, rule, and path-budget reason. Distinguish this from unsupported identity or call effects. |
| Ignored-result helper summaries do not converge within their iteration budget | All helper summaries for that rule are cleared. | Rule and analyzed source scope; ordinary local checking can still run. |
| Local handles, cleanup identities, closures, calls, or syntax cannot be modeled | Several conservative `None` paths decline a plan, root, or expression. For must-complete contracts, `unmodeled_contract_handle` reports a matching acquisition in a reachable function declined because of unsupported storage or transfer. This does not prove the acquired handle is what escaped. | Report other declined plans with a precise reason and location where available. Do not label ordinary nonmatches as skipped analysis. |
| A keyed cleanup call is absent from the lowered graph | Explicit call-sequence and must-complete contract rules report `unmodeled_cleanup_call` for the first matching call in a reachable declined function when a registration is present. Direct nested calls such as `root.remove(choose(key))` are followed. Standalone, returned, and simple local-assignment JavaScript, TypeScript, and TSX conditionals with simple boolean tests and direct calls, identifiers, or literals are lowered into separate paths; destructuring, multiple declarators, and more complex expressions remain unmodeled. | Track the remaining cleanup expressions. Other reasons a plan can be declined still need separate coverage. |
| A result-producing call is in an unmodeled conditional | Direct calls in the arms of unsupported standalone, returned, or assigned conditional expressions report `unmodeled_conditional_result` for applicable result-use rules. The supported conditional form has bounded, side-effect-free boolean tests and modeled arguments; unsupported tests or arms remain incomplete. | Extend expression modeling without treating unsupported branches as clean. Other result expression shapes still need separate coverage. |
| External static tool is unavailable or fails | Review reports include structured analyzer-scoped issues for unavailable ast-grep and golangci-lint and for execution errors from ast-grep, golangci-lint, and Clippy. Clippy findings remain available even when another target fails. Cargo audit errors identify the affected lockfile. Existing text warnings remain. | Other tools and partial failures still need structured coverage; do not imply that other analyzers failed. |

On Windows, a static review of the pinned JPlag trim fix reported no
`summary_dependency_*` limitations, and the selected JPlag and Go tools
replays retained their prior results. These two cases are too few to estimate
the frequency of the new warnings across projects.
Static reviews of the pinned JPlag and RediCloud fixes also reported no
`package_index_unavailable` limitations; this does not establish their
frequency across other repositories.
After parsing unclassified sources, one Windows debug run on each pinned diff
reported zero `package_index_*` issues. The previous-main and modified builds
took 7.02 and 6.43 seconds for JPlag, and 9.61 and 8.17 seconds for RediCloud,
respectively. These sequential single runs include checkout and other analyzers;
they are not a reliable estimate of typical performance or warning frequency.
After switching the helper index to parsed package declarations, single
Windows debug reviews of the same diffs took 7.91/7.62 seconds before/after
for JPlag and 10.82/10.76 seconds for RediCloud, with no package-index warnings.
These end-to-end timings include other analyzers and do not establish general
performance or accuracy.
After extending syntax-based package matching to callers and same-directory
helpers, single Windows debug reviews of those diffs took 7.97/7.59 seconds
before/after for JPlag and 12.41/9.97 seconds for RediCloud. Neither produced
the new package-resolution warnings. These are end-to-end single runs, not a
general performance or warning-frequency estimate.

The experimental Go error probe distinguishes package or call-site budget
exhaustion, package loading, type checking, snapshot mismatches, and rejected
requests in coverage, scoped to a repository-relative package directory when
available. Unknown or malformed probe responses and process failures retain
the generic rule-scoped incomplete-checker reason. These reports do not expose
raw subprocess errors.

Rust lowering supports discarded statement matches, function-tail matches,
direct `return match`, and matches used as simple initializers or assignments.
Most supported matches require a final wildcard. Scrutinees can
include simple field paths and supported direct calls. Arms can use literals,
qualified unit variants, nested tuple variants, reference bindings, and
alternatives that introduce no names. Arm-local names receive distinct identities, but the analyzer
does not connect them to the matched value or resolve whether an identifier
pattern denotes a constant. Unresolved projections report
`rust_match_binding_projection`. Arms can contain supported local assignments
and statement-position conditionals, including early returns before an arm
produces its value. A final unguarded wildcard guarantees coverage. Autoreview
also checks wildcard-free matches against enums declared directly in the same
module when every arm names its variant through `self::`. Each variant needs
one unguarded arm that covers the whole payload. Attributes on the enum,
variants, or arms and paths through imports or aliases still need separate
evidence. [Rust match expressions](https://doc.rust-lang.org/reference/expressions/match-expr.html)
Returned arms preserve result identity on each exit. Guards preserve the
evaluation order of `&&`, `||`, and `!` and carry effects to the next arm
when the guard fails. Let chains in a match guard expose names to later
operands and the selected arm. The next arm resolves names in its own scope.
Matches used in other nested value positions and guards whose operands need
additional lowering still produce coverage diagnostics. [Rust match expressions](https://doc.rust-lang.org/reference/expressions/match-expr.html) [Rust lazy boolean operators](https://doc.rust-lang.org/reference/expressions/operator-expr.html#lazy-boolean-operators)

Rust `let-else` lowering represents both pattern outcomes when the
initializer is supported and every fallback path ends with `return`, `break`,
or `continue`. This includes supported `if` and `match` fallbacks. Fallbacks
that rely on macro expansion or a callee's return type still report incomplete
coverage. The fallback sees the outer bindings. Names introduced on the
success path have distinct identities and report
`rust_let_else_binding_projection` because their relationship to the
initializer is unresolved. Grouped `if` and `match` initializers evaluate their
selected arm before the pattern test. An explicit exit in an arm leaves before
either pattern outcome. [Rust let statements](https://doc.rust-lang.org/reference/statements.html#let-statements)

Rust statement-position `if let` and `while let` can use simple patterns
and let chains. Chain operands execute from left to right. Each successful
pattern exposes its names to subsequent operands and the success body.
Failure goes to the original `else` scope or exits the loop. Bindings
whose source values cannot be projected report
`rust_conditional_binding_projection`. Simple value-producing
`if` and `if let` expressions also preserve the selected arm when they
form a function return or initialize a single `let` binding. These positions
also accept grouping parentheses around supported `if` and `match` values.
Ordinary `if` and `while` conditions short-circuit `&&` and `||` when the operands
are supported, including grouped and negated conditions. [Rust if expressions](https://doc.rust-lang.org/reference/expressions/if-expr.html) [Rust lazy boolean operators](https://doc.rust-lang.org/reference/expressions/operator-expr.html#lazy-boolean-operators)

Supported `if` and `match` expressions can also supply direct arguments to
functions and methods. Autoreview evaluates the receiver and arguments in
source order and passes the selected arm's value to the call. An early exit
inside an argument skips the remaining operands and the call. [Rust operand evaluation order](https://doc.rust-lang.org/reference/expressions.html#evaluation-order-of-operands)

Supported `if` and `match` expressions can supply tuple elements and elements
of array literals that list their values. Elements execute from left to right.
An early exit skips later elements and any enclosing call that needs the
aggregate. Result-use analysis can follow a whole array or tuple. It reports
`rust_aggregate_element_projection` when individual element reads in a
staged aggregate remain unresolved. [Rust array expressions](https://doc.rust-lang.org/reference/expressions/array-expr.html)

Result-use analysis distinguishes literal array indices and numeric tuple
fields on direct literals and immutable local bindings initialized from those
literals. It follows chains such as `matrix[1][0]` and `pair.0[1].2` when the
literal initializer determines each traversed shape. A local qualifies when
all its uses are supported element reads. Reading a selected leaf leaves
sibling results eligible for discarded-result findings. Using a selected
subaggregate as a whole observes its contents. Array indices can also come
from an immutable local initialized with a literal `usize` value or copied
from another such local. The analyzer folds `+`, `-`, `*`, `/`, and `%`
over these values and literals, including in immutable initializers. It
also folds `&`, `|`, `^`, `!`, `<<`, and `>>` when the value is portable.
For example, masking a complement can eliminate its target-width-dependent
high bits. Shift counts must be under 16 and provably safe even if the
count expression uses an 8-bit signed type. Left shifts that could discard
bits on a 16-bit target and shifts of unmasked complements stay unresolved.
The analyzer also folds `as usize` on nonnegative integer literals and
known immutable locals. A literal must fit both its source type and a
16-bit `usize`. A computed local qualifies when its evaluation also agrees
for an 8-bit signed source. Direct casts of compound expressions, negative
values, truncation, and casts to a shadowed type stay unresolved at the
final `as usize` conversion. Fixed-width casts before it can truncate,
reinterpret sign bits, and sign-extend, including when intermediate
values pass through immutable locals. For example, `257u16 as u8 as usize`
selects index 1. The final value must be nonnegative and fit a 16-bit
`usize`. Target-dependent conversions and `as isize` stages stay
unresolved.
[Rust numeric casts](https://doc.rust-lang.org/reference/expressions/operator-expr.html#numeric-cast)

The analyzer follows lexical shadowing and leaves an index unresolved when
attributes, imports, or macros can change its binding. Each arithmetic intermediate must
fit the smallest Rust `usize` width of 16 bits. Overflow, underflow, zero
divisors, and excessively deep expressions stay unresolved. [Rust arithmetic operators](https://doc.rust-lang.org/reference/expressions/operator-expr.html#arithmetic-and-logical-binary-operators) [Rust numeric types](https://doc.rust-lang.org/reference/types/numeric.html#machine-dependent-integer-types)

Mutable indices, runtime values, tuple structs, intermediate values with
unknown shapes, borrows, mutation, and
escapes of the original binding still need additional modeling. [Rust array indexing](https://doc.rust-lang.org/reference/expressions/array-expr.html#array-and-slice-indexing-expressions) [Rust tuple indexing](https://doc.rust-lang.org/reference/expressions/tuple-expr.html#tuple-indexing-expressions)

An array repeat can use a supported `if` or `match` as its repeated value.
Autoreview evaluates that value once, including when the length is zero. A
literal zero length leaves the resulting array with no elements to observe.
Literal indices into a repeat with literal length select the same repeated
value. Whole-array result tracking treats unresolved lengths as potentially
nonempty and reports the aggregate projection limitation. Compile-time length
expressions, inline const blocks, const item operands, and other repeat-value
shapes remain outside this coverage. [Rust array expressions](https://doc.rust-lang.org/reference/expressions/array-expr.html)

Rust `match`, conditional patterns, `let-else`, ordinary `let`, and `for`
support tuple, struct, slice, and reference patterns. The analyzer follows
shorthand and renamed struct fields, nested patterns, ignored rest fields or
elements, and supported `@` bindings. It projects individual values from
direct tuple and array literals, including fixed-width rest patterns, and
from explicitly initialized struct fields. It also projects tuple payloads
from a `self::Enum::Variant` constructor proven by the local enum declaration.
Initializers run in source order. Explicit captures such as `value @ _`
establish a binding in conditional patterns without resolving bare names
as constants. The same projections can follow an immutable local and its
single-use aliases within one block. The analyzer captures each component
when the initializer runs and transfers it when the pattern binds it.
Opaque initializers, struct updates, and locals with other uses still
report incomplete coverage. [Rust patterns](https://doc.rust-lang.org/reference/patterns.html#destructuring)

`for` loops can bind whole items or destructure them from by-value array
literals with up to eight items, including arrays reached through those
immutable locals. The analyzer evaluates every array item before entering the loop
and follows each binding through `break`, `continue`, and return. Dynamic
iterators, repeated arrays, and nested `for` loops retain the unresolved
projection diagnostic when item identities cannot be proven.

Statement-position `unsafe` blocks follow the control flow of their body.
Loop labels resolve `break` and `continue` from loop bodies and supported
boolean condition blocks, including jumps to an outer loop. A labeled block
can supply its value through a named `break` or its tail expression. The
analyzer tracks those values through assignments, returns, and call arguments.
[Rust loop and labeled block expressions](https://doc.rust-lang.org/reference/expressions/loop-expr.html)

Or-patterns can bind names in unguarded match arms, conditional patterns,
`let-else`, and supported destructuring. The alternatives must bind the same
names with matching explicit `ref` and `mut` modifiers. Each name has one
local identity across the alternatives, and its source projection still
reports incomplete coverage. Guarded match arms with binding alternatives
need separate modeling because overlapping patterns can run the guard more
than once. [Rust or-patterns](https://doc.rust-lang.org/reference/expressions/match-expr.html#or-patterns)

When a supported `if` or `match` supplies a tuple, the analyzer follows calls
through the selected arm,
including calls in tuple elements and in supported eager unary and binary
operands. Explicit exits leave before the new bindings take effect. [Rust operand evaluation order](https://doc.rust-lang.org/reference/expressions.html#evaluation-order-of-operands)

Autoreview follows explicit calls in the evaluated operands of array
literals, indexing, ranges, field reads, casts, and dereferences. Rust
evaluates these operands in source order. Implicit trait calls for indexing
or dereferencing still need additional modeling. [Rust operand evaluation order](https://doc.rust-lang.org/reference/expressions.html#evaluation-order-of-operands)

Report scopes should distinguish an entire file, a function or root, a rule,
and an imported dependency. Findings from unaffected scopes remain useful.
Deduplicate repeated limitations across callers while retaining enough location
information to identify the affected code. Replay and CI gates must not count a
skipped scope as a clean negative example.

The JSON review report now includes an optional `analysisCoverage` array for
read and syntax problems, dependency discovery limits, finally lowering,
path-state exhaustion, skipped paths, and helper-summary convergence limits.
Go discovery also reports unreadable package files and files whose package
cannot be identified, including files that cannot be bound to an import.
Rust discovery skips an external `mod` declaration when a successfully parsed
file contains no identifier reference to that module outside external module
declarations. References in imports and macro arguments are retained, and a
file with syntax errors falls back to loading its modules. This reduces the
chance that unrelated files consume the dependency budget; it does not model
code generated by macros. On the Autoreview diff from `56b2a12` to `14e6ff8`,
one local static review previously reported two dependency-limit warnings;
with this filtering, neither appeared and the same review had no deterministic
findings. Four unresolved-import warnings remained. This is one observation,
not a general performance or completeness measurement.

Rust discovery reports a used `crate::`, `self::`, or `super::` import that cannot be resolved
through an unambiguous chain of ordinary external module declarations. This
includes directly called imported helpers, conditional imports, `#[path]`, and ambiguous crate roots; other Rust
import shapes remain outside this diagnostic. Supported named and wildcard
`pub use` chains are followed; unresolved or unsupported exports reached by a
helper call are reported as incomplete.
For an immediate child using a parent's private module import, discovery also
follows a single unconditional import to a verified module file. Conditional,
ambiguous, wildcard, and unsupported imports remain unresolved. On the same
Autoreview diff, name-specific diagnostics showed eight unresolved names before
this change and six afterward; the two resolved names were private parent
module imports. The six remaining names were associated calls on imported types.
This single comparison does not establish general recall or precision.
JavaScript and TypeScript discovery reports unresolved relative code imports
with runtime bindings. Side-effect, type-only, asset, and bare-package imports
are outside this particular diagnostic.
Named and wildcard web re-exports are followed across files. Unresolved or
unsupported re-exports and reachable ambiguous helper targets are reported;
cycles are handled, and resolution has step and depth limits that are also
reported. Synchronous top-level `const` arrow functions and function
expressions, including direct default exports, can be resolved as helpers.
Namespace re-exports, mutable or async function values, and function values
returned by factories are not resolved as named helpers.
Entries identify the analyzer, reason, scope, and available path, line, and
rule. The same issues are summarized in `analyzerWarnings` for text reports.
Dataflow replay fails affected cases instead of treating them as clean. Other
unresolved imports and unsupported expressions are not yet fully reported, so
an empty array is not a guarantee of complete coverage.

For JavaScript, TypeScript and TSX, a registered result directly wrapped in an
array or spread passed to a call is reported as `wrapped_result_receiver`.
The analysis does not yet follow individual array elements into callees, even
when a helper resolves; the warning can therefore appear for a receiver that
actually handles every element. An awaited result is not treated as an
unobserved promise by this check. Results assigned before being placed directly
in an array or spread argument are also tracked through supported aliases and
helper calls and reported under `unresolved_result_receiver`. Simple array
literals can also be stored and aliased before a call, including arrays returned
or passed through supported helpers. Known elements remain tracked when another
element uses an unsupported expression; direct calls to supported helpers in
array literals are followed. This does not model array mutations, every element
expression, or all collection APIs.
