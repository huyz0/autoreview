# Deterministic smell-rule coverage matrix

This matrix records representative coverage and the next evidence needed for
each supported stack. The [design sweep](smell-coverage-sweep.md) and
[cross-file sweep](cross-file-smell-coverage.md) describe the previous
extensions. Use `autoreview rules list --json` for the current built-in
catalog and `autoreview doctor` for analyzer availability.

## Smell families and feasibility

| Family | Current evidence | This sweep | Evidence needed to go further |
| --- | --- | --- | --- |
| Bloat and cohesion | Configurable function, branching, class, and module metrics. Field groups for indexed Go, JVM, and web types. | Retains the size and cohesion findings and the reporting thresholds. | Direct field and call resolution through inheritance, decorators, aliases, or callbacks can distinguish collaborating methods from independent responsibilities. |
| Coupling and architecture | Go, JVM, and web import cycles, configured layers, and package dependency budgets. | Extend the opt-in budget to distinct resolved internal runtime modules imported by a configured web source file. Cite the contributing imports. | Package-level web budgets need workspace and export identities. Additional transitive policies need a graph that accounts for dynamic imports and conditional exports. |
| Duplication and redundancy | Exact duplicate blocks, normalized AST blocks, and local repeated conditions, assignments, or branches. | Match repeated bare logical operands in twelve language families. The advisory asks reviewers to preserve shared, volatile, or otherwise observable reads. | Repeated expressions with calls or field accesses need effect and identity evidence. Behavioral duplication needs a stronger equivalence model. |
| Errors and resource lifecycles | Selected all-path cancellation, returned-result, cleanup, and exception checks. | Flag direct returns in four cleanup rule variants. Preserve the existing Go SQL rows rule while recognizing a checked immediate deferred closure around a stable rows binding. | Conditional cleanup and ownership transfer across helper chains need more path and binding evidence. General race and lock-order checks need resolved shared identities. |
| Performance and persistence | Query-in-loop, typed query helpers, repeated allocation, loop collection work, and selected persistence contracts. | Match literal regular-expression construction in direct Rust and C# loop-body declarations. | Broader regex recognition needs resolved import/type identities. Implicit ORM queries, caching, and actual I/O cost need query counts, ownership contracts, or runtime traces. |
| Testing | Known framework assertions, discarded async assertions, test-state checks, and selected mocking contracts. | Flag literal successful assertions in Python and qualified standard APIs in Java, Kotlin, and Rust. | Framework registration, generated tests, helpers, and async completion need reliable runner and call-resolution evidence. Assertion quality usually needs behavior or mutation evidence. |
| Configuration and artifacts | Parsed artifacts, scoped deployment policies, compatibility checks, and rule-specific incomplete-analysis reporting. | Identify repeated literal Compose environment names per service and link the first declaration. | Runtime interpolation, override order, and deployments assembled from multiple files require the effective configuration. |

JavaScript includes JSX. TypeScript syntax rules in this sweep also run
on TSX. The findings run through the existing deterministic diff review.
Choose `--aspects design,architecture,correctness,performance` to focus
on the shipped smells.

## Source and framework stacks

| Stack | Representative current capability | This sweep and next boundary |
| --- | --- | --- |
| Go | Complexity, package graph and symbol index, bounded flow, optional compiler evidence, database/sql and Testify rules. | Repeated logical operands and the Go SQL rows cleanup fix. Build-specific declarations and resource escapes need more type and ownership evidence. |
| Java | Complexity, cross-file JVM hierarchy, Spring, JDBC, Hibernate, Reactor, Servlet, and JUnit rules. | Repeated operands and qualified JUnit literal assertions. The existing Java cleanup rule already covers finally exits. Library classes and overloads require verified classpath evidence. |
| Kotlin | Complexity, JVM graph, corpus-backed coroutine checks, Gradle Kotlin DSL and Kotlin Test. | Repeated operands and qualified Kotlin Test literal assertions. Scope functions, deferred callbacks, and Kotlin overloads need compiler evidence. |
| JavaScript and JSX | Module resolution, flow and local binding analysis, Node, Express, NestJS, React, Angular, Jest, and Testing Library patterns. | Repeated operands, return in finally, and opt-in module dependency budgets. Dynamic CommonJS and runtime framework registration limit cross-file checks. |
| TypeScript and TSX | Web capabilities plus optional typed promise evidence and supported node-postgres helpers. | Same web changes. Package exports with condition selection, custom compiler configurations, and indirect promise aliases need stronger resolution. |
| Rust | Syntax, explicit module and alias resolution, Cargo layers, Clippy, Tokio, SQLx, Diesel, and Mockall. | Repeated operands, qualified standard assertions, and literal regex construction. Macro expansion and conditional module discovery limit whole-crate dead-code proofs. |
| Python | AST metrics and local checks, including exits from finally, selected flow and Django, DRF, Flask, FastAPI, Pyramid, SQLAlchemy, and Lambda patterns. | Repeated operands and literal true assertions. Dynamic attributes, decorator execution, and ORM fetch plans remain scoped. |
| Ruby | AST metrics and local syntax, Rails and selected HTTP, OpenSSL, and JWT APIs. | Repeated operands and return in ensure. Monkey patching, blocks, and framework callbacks need resolved identities. |
| PHP | AST metrics, local syntax, and Laravel, Symfony, and WordPress patterns. | Repeated operands and return in finally. References, autoloading, and magic dispatch constrain interprocedural checks. |
| C# | Tree-sitter metrics and local API matching, ASP.NET configuration and selected .NET APIs. | Repeated operands and qualified literal regex construction. Roslyn evidence can resolve aliases, overloads, and partial classes. |
| C | Syntax and metrics, standard-library and system-header checks. | Existing local coverage carries this batch. Volatile and macro-expanded reads need preprocessor and type evidence before widening redundancy checks. |
| Elixir | AST metrics, local expressions, and known-library checks. | Repeated bare operands. Macro expansion and custom operators must be resolved for stronger claims. |
| Solidity | Contract and function metrics, local syntax and selected contract rules. | Repeated bare operands. Inheritance, modifiers, and external execution need compiler and call-graph evidence. |
| Apex | Native `.cls` and `.trigger` checks for repeatable SOQL, SOSL, DML, and selected metered operations in loops. | Existing governor-limit checks carry this batch. Indirect calls and the actual transaction budget require additional call and runtime evidence. |
| Scala and sbt | Native source checks for selected index bounds and compiler options, plus Scala Play configuration checks. | Existing checks carry this batch. Resolved receivers, overloads, and sbt setting precedence are needed for wider coverage. |
| OCaml and interfaces | AST metrics, Boolean and redundant branches, standard-library and portability policies. | Existing resolved local checks carry this batch. Functors, signatures, and overloaded local operators need binding evidence. |
| Bash and sh | Interpreter-aware AST metrics and shell syntax checks. | Existing checks carry this batch. Expansion and command identity constrain support for effect-sensitive smells. |
| Other framework-specific inputs | Latest native coverage is indexed in the [framework and Semgrep audit](semgrep-audit/README.md), including SDK configuration, Scala Play configuration, and Hugo inputs. | Keep framework-specific rules scoped to recognized API or format evidence. Whole-program claims need the appropriate parser, module resolver, or runtime contract. |

## Artifacts and policy stacks

| Stack | Representative current capability | This sweep and next boundary |
| --- | --- | --- |
| Dockerfile and Containerfile | Stage and instruction checks, repeated exposed ports, and declared security policies. | Existing checks carry this batch. Expanded variables and chained build steps need resolved build state. |
| Docker Compose | Version, declared service settings, and repository policy checks. | Add duplicate list-form environment names. YAML aliases can provide literal entries. Unresolved names have rule-scoped coverage issues. Effective service overlays require deployment configuration. |
| Kubernetes and Argo | Container and Pod policy, duplicate environment names, and supported manifest relationships. | Existing checks carry this batch. Effective admission, server defaults, and external resource ownership need cluster context. |
| Terraform, cloud JSON, and AWS CDK | Selected declared-resource checks across AWS, Azure, GCP, and Kubernetes. | Existing checks carry this batch. Imported modules, effective overrides, and runtime drift need a resolved deployment plan. |
| nginx | Directive context and repeated literal locations, plus recognized proxy and routing settings. | Existing checks carry this batch. Include expansion and runtime routing require a resolved config. |
| GitHub Actions and GitLab CI | Workflow contracts and recognized job, permissions, or deploy settings. | Existing checks carry this batch. Dynamic matrices and called pipeline resolution constrain whole-workflow analysis. |
| Cargo, npm, pnpm, Yarn, Gradle, Renovate, and lockfiles | Package boundaries, manifests and publication, release/version policies, and configured dependency analysis. | Existing checks carry this batch. Publication and build systems need complete resolved inventories before consolidation or removal. |
| PostgreSQL migrations, Protobuf, OpenAPI, and MyBatis | Migration safety, declared compatibility rules, and mapper/schema structure. | Existing checks carry this batch. Operational safety and equivalence need baseline schemas, database plans, or downstream consumers. |
| Locale catalogs, HTML and templates including JSP, Android XML, Servlet, Spring app config, ASP.NET config, and other supported settings | Format-specific validation and narrow framework contracts. See [rule settings](rule-settings.md) for path and policy selectors. | Existing checks carry this batch. Effective rendering, inheritance, and runtime selection need additional context. |

## Verification scope

The syntax additions have matching and clean fixtures, including existing
TSX parity. The architecture budget counts distinct resolved targets and
reports only a proven overage. The Compose check covers duplicates on the
same or different lines, separate services, mapping syntax, and dynamic
names. The Go cleanup cases cover capture stability and verify that
conditional, late, unrelated, and reassigned closures retain the warning.
These fixtures establish the supported cases and clean controls.
