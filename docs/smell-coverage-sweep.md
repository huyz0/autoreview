# Deterministic smell coverage by stack

The sweep adds four shared syntax-rule families, expands syntax-tree metrics
to nine more languages, and uses the existing symbol index to find disjoint
groups of methods that operate on separate fields. The rules run in
`autoreview diff --static-only --aspects design`. A finding identifies the
measured structure or matched syntax and gives a reviewer a location to inspect.

## Source languages

| Stack | Added checks or measurement | Evidence for wider coverage |
|---|---|---|
| Go | Self-assignment, identical return expressions in adjacent if/else branches, and disjoint field groups across methods on the same receiver. | Build-aware type and call resolution can distinguish intentional wrappers and receiver aliases. |
| Java | Self-assignment, redundant Boolean ternaries, identical ternary values, empty finally, and disjoint field groups. | Method dispatch evidence can connect groups that collaborate through inherited or implicit receiver calls. |
| Kotlin | Self-assignment, redundant Boolean if expressions, identical conditional values, empty finally, and disjoint field groups. | Compiler evidence can identify scope functions, extension receivers, and deferred callbacks. |
| JavaScript and JSX | Self-assignment, redundant Boolean ternaries, identical ternary values, empty finally, and disjoint field groups in indexed classes. | Resolved component and callback identities can support frontend lifecycle and shared-state checks. |
| TypeScript and TSX | The same four syntax families and field-group analysis, with TypeScript pattern variants for both grammars. | Compiler evidence can track indirect promise use and distinguish type-only relationships. |
| Rust | Self-assignment, Boolean if expressions, and identical if-expression values. Existing thresholds cover Rust functions, required trait items, and large modules. | Expanded receiver and trait resolution can support cohesion and delegation checks. |
| Python | Self-assignment, redundant Boolean conditional expressions, finally containing just pass, and AST metrics for functions, classes, and match branches. The existing Python analyzer covers identical branches. | Dynamic attributes, decorators, and method resolution need additional evidence for ownership and reachability. |
| Ruby | Self-assignment, redundant Boolean ternaries, identical ternary values, empty ensure, and AST metrics for methods, classes, modules, and case branches. | Blocks and metaprogramming require execution and receiver models for interprocedural checks. |
| PHP | Local-variable self-assignment, redundant Boolean ternaries, identical ternary values, empty finally, and AST metrics for functions, types, switch, and match. | PHP references and magic dispatch need identity tracking before widening to lvalues or cross-file flows. |
| C | Identifier self-assignment, identical ternary values, and AST metrics for functions and switches. | Preprocessor and type evidence can distinguish macro-dependent branches, volatile stores, and function-pointer targets. |
| C# | Self-assignment, redundant Boolean ternaries, identical ternary values, empty finally, and AST metrics for methods, classes, interfaces, and switch branches. | Roslyn or equivalent compiler evidence can support nullable flow, overloads, and partial types. |
| Elixir | Redundant Boolean conditionals, identical conditional values, and AST metrics for explicit function and macro declarations and case/cond/receive clauses. | Expansion and dispatch evidence can distinguish standard forms from user-defined macros and runtime behaviours. |
| Solidity | Self-assignment, redundant Boolean ternaries, identical ternary values, and AST metrics for contract functions and contract size. | Compiler and call-graph evidence can distinguish modifiers, inheritance and external calls. |
| OCaml | AST metrics for explicit function bindings, methods, objects, and match arms. The existing OCaml analyzer covers Boolean comparisons and identical branches. | Module signatures, functor applications, and implicit function values need stronger resolution. |
| Bash and sh | AST metrics for functions and case arms, using shell syntax and interpreter selection. Shell functions use positional parameters. | Command identity and expansion-sensitive reasoning need additional evidence before wider control or data-flow checks. |

The complexity analyzer uses the existing configurable thresholds. Metrics
cover the supported syntax for function length, explicit parameter count,
branch complexity, nesting, explicit returns, and direct member or dispatch
branch counts. Syntax with independent callable bodies is measured in its
own scope where supported. Bash and OCaml use positional arguments or
expression returns where an explicit declaration or return count is absent.

Disjoint field groups require at least three methods and two distinct
fields per group. The symbol index supplies field references from the
supported Go, JVM, and web extractors. Field grouping is advisory because
method calls and framework entry points may connect those groups. Large
class and module findings also remain advisory.

## Other repository inputs

| Stack or input | Sweep disposition |
|---|---|
| Dockerfile and Containerfile | Report the same literal EXPOSE range and protocol twice in one instruction. An omitted protocol means TCP. Existing build checks cover stage and instruction structure. |
| Docker Compose | Report the obsolete top-level version key. Current Compose uses the Compose Specification. |
| Kubernetes and Argo YAML or JSON | Report duplicate environment names in the same workload container. Existing checks cover supported workload and Argo manifest shapes. |
| nginx | Report repeated literal location declarations under the same parent. An exact location and a prefix location can coexist. |
| Terraform, cloud JSON, and deployment policy files | Existing rules inspect declared resource relationships and selected provider settings. Detecting redundant effective resources requires module, override, and deployment context. |
| GitHub Actions, build metadata, package manifests and lockfiles | Existing tools check workflow contracts, package dependencies, and version policies. Removal or consolidation requires evidence from resolved jobs, entry points, or workspace policy. |
| PostgreSQL migrations, Protobuf, OpenAPI, and XML mappers | Existing checks cover migration and compatibility contracts. Duplicate behavior, rewrite cost, or operational compatibility can require a base schema, queries, or downstream consumers. |
| Locale catalogs, ERB and other templates, Hugo, Android XML, and app configuration | Existing format-specific analyzers can cite missing or invalid keys and recognized framework contracts. Consolidation across variants requires locale, render, or runtime context. |

The [antipattern inventory](antipattern-coverage.md) maps broader design,
performance, and reliability smells to the evidence needed for additional
checks. Arbitrary equivalence, domain boundaries, and operational cost
remain review questions until the project supplies a measurable contract.
