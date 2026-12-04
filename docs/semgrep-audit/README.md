# Pinned Semgrep audit

[decisions.tsv](decisions.tsv) tracks definitions from
[semgrep/semgrep-rules at a5ad1714](https://github.com/semgrep/semgrep-rules/tree/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2).
The key is the upstream path and rule ID. The inventory includes 2,152 detector
definitions and the starter example in `template.yaml`. It excludes 78 embedded
rule examples from upstream `*.test.yaml` inputs and their fixed counterparts.
Those examples remain fixtures for the actual rules.

The recovered Cloud base is `5fdd60364411c60c0314feb3ed71256f91ecdbae`.
Historical local totals were 2,153 classified definitions, 441 native gaps and
14 pending typed replays. The local ledger and fixture receipts were unavailable.
A pending row in this ledger means its decision still needs to be recovered or
verified in Cloud. Historical totals cannot identify individual rows.

`covered` records verified coverage in the stated scope.
`partial` records verified coverage with a material semantic difference.
`gap` means the proposed native rule is absent or misses the relevant case.
`out-of-scope` records a decision and the reason. A catalog hit alone is not a
coverage verdict. Cite the pinned fixture and controls, runnable native test or
replay, and meaningful differences when confirming a row.

## First checkpoint

Detector source verified at `f85240c811466d8c019bb1d4cc2127c3e3ae2086`.
Four new native rules passed focused tests and exact-ID static replay. The
test-built CLI SHA-256 was
`86153a7015a5ea41a3abef406a96758f6843dfa0dccb6e2f2cf589ab86706081`.
Run `python3 docs/semgrep-audit/replay-handoff.py <test-built-cli> <pinned-semgrep-checkout>`
to regenerate the pinned fixtures and compare each native result by ID, path
and line. The helper accepts `AUTOREVIEW_FIXTURE_RULE_IDS` for the four handoff
IDs. The repository's built-in fixture selector applies to pattern and taint
suites.

Full workspace conformance passed with `cargo test --workspace --locked --offline`,
four test threads, and the configured Go, ast-grep and TypeScript test tools.
The offline run skipped three explicitly live API tests
`mines_real_pr_comments_from_a_real_public_bitbucket_repository`,
`a_bad_client_id_is_clearly_rejected_by_the_real_github_api`, and
`a_bad_token_is_clearly_rejected_by_the_real_bitbucket_api`. The existing
ignored historical promise replay remained ignored. The initial run needed a
writable cache, and the following run hit an HTTP 403 from the live Bitbucket
test. No standalone AutoReview build, live model review or Semgrep engine run
was used. Pinned fixture annotations supplied upstream expectations.

uv's published documentation and the installed uv 0.13.9 independently
reject the fixture's month and year units. The native detector follows the
fixed-duration semantics. [uv dependency cooldowns](https://docs.astral.sh/uv/concepts/resolution/#dependency-cooldowns)

## Second checkpoint

Detector source verified at `92f80d67cf175795545c1ff46390b795c73b774f`.
The shared JSON reader preserves MCP credential redaction and supports strict
JSON for Claude Code project settings. Three focused CLI tests passed, including
changed-lines behavior when a multiline value or a sandbox enabling flag changes.
Exact native replay found blanket MCP approval at upstream line 3 and the weaker
nested sandbox at upstream line 12 after each value was placed in its documented
scope. Raw commented files, duplicate overrides and flattened keys stayed
clean. The four first-checkpoint rule replays passed again.

Run `python3 docs/semgrep-audit/replay-claude-settings.py <test-built-cli> <pinned-semgrep-checkout>`
to regenerate the recorded fixture cases. Project `permissions.defaultMode`
bypass is ignored from Claude Code 2.1.257. Shared-project MCP approval is
subject to workspace trust, and managed settings can impose stronger sandbox
settings. [Claude Code settings](https://code.claude.com/docs/en/settings) · [Settings reference](https://code.claude.com/docs/en/settings-reference)

The full offline workspace suite passed with the same three live API exclusions
and existing ignored historical test. The test-built CLI SHA-256 was
`ade6996049e06713d963992565bd26e8818620c6403f891c89ba94d9c37f803a`.
The ledger adds 226 decisions across AI best practices, package managers,
WordPress, Semgrep authoring, and Rails. Most replay observations for existing
rules are attributed to the published base `5fdd603`. No Semgrep engine or live
model review was used.

## Third checkpoint

Detector source verified at `794162c2910c83228aa867e1f1a7e5e1282801b4`.
The Semgrep authoring analyzer checks recognizable declarations before attempting
formula analysis. The pinned blank message at line 14 and fused pattern-list
separator at line 11 reported their exact native IDs. The valid sibling and both
repaired fixtures stayed quiet. The first two checkpoints' six exact-ID rule
replays also passed. Use
`python3 docs/semgrep-audit/replay-semgrep-declarations.py <test-built-cli> <pinned-semgrep-checkout>`
for the two declaration rules.

Full offline conformance passed with 2,107 successful tests and the same
exclusions as the preceding checkpoint. The test-built CLI SHA-256 was
`64f7043aeff475e677a15d9c705ac303cef63affc6c59b97d2e0a5f901b02828`.
The ledger records 172 further decisions across Dockerfiles, NGINX, PHP language
rules, Ruby language and JWT rules, and Express. It also updates the two
previous authoring gaps. Baseline fixture code was analyzed statically and
upstream marker expectations came from the pin.

## Fourth checkpoint

Detector source verified at `cfd2c15fb4189e914170daffc3e4b038040ffb51`.
PHP request provenance now uses the shared taint engine. The exact native
fixture ID `php-request-to-html-output` passed, and both pinned output rules
matched eight of nine labelled positives. Ten labelled clean markers per
fixture produced no exact native findings. The receipt in checkpoint
`2989240` records unsupported operations separately from clean results.
One illustrative
comment in each upstream file was replaced, preserving executable fixture
source and line numbers. No PHP was executed. The full offline workspace suite
passed with the same live API exclusions and existing ignored historical test.

The ledger adds 338 decisions across C#, JavaScript browser and language
security, Kubernetes, and generic credential signatures. The opt-in
`artifactChecks.gitleaks` review used Gitleaks 8.30.1 and its stock local
signatures. For the 175 upstream Gitleaks definitions, AutoReview reported
239 of 249 labelled positives and the matching named signature confirmed
232 of those. Eleven definitions lacked a labelled positive. For the 50
other generic credential definitions, isolated replay matched 45 of 115
labelled positives and three of 74 labelled clean cases. The inventories
record off-by-default behavior, differing matcher and allowlist semantics,
and upstream-clean hits. Excerpts were checked for redacted shapes, and
unrelated static analysis coverage limits did not affect the Gitleaks scan.

`replay-gitleaks.py` reproduces the 175-definition replay using a verified
AutoReview CLI, the pinned checkout, a Gitleaks 8.30.1 executable with the
release's `default.toml` beside it, and a scratch output directory. All
credential scanning was local. No validity checks contacted providers.

## Fifth checkpoint

Detector source verified at `3fa2ccca64d5e9bb27b06b3e86eeb0a5efd47d7c`.
The Dockerfile credential classifier now recognizes all eight pinned positives,
including the two previously missed key names. The shared successful-layer
cache analysis now recognizes explicit Zypper metadata refresh and repository-wide
cleanup. The ordinary pinned install-only file stayed quiet because package
retention and implicit refresh depend on repository configuration. The replay
records a focused metadata positive and clean controls for cleanup and mounts.
[Zypper clean reference](https://manpages.opensuse.org/Tumbleweed/zypper/zypper.8.en.html#clean)

Full offline workspace conformance passed with 2,110 tests and the same
exclusions. The combined CLI SHA-256 was
`7f3e6d6fd7e8e407ac3ee92d4c1e2f943f4297ca4f7aeb6816546ddea17ea0ce`.
Exact static replay covered both Dockerfile IDs and the previous PHP output
rule. The ledger adds 194 decisions across Go language rules, AWS Terraform,
GitHub Actions, Docker Compose, OpenAPI, Argo, and GitLab.

## Sixth checkpoint

Detector source verified at `35a536142a3f2142c31c8f83102a2d3f90ebd998`.
Two shared typed Terraform checks cover three pinned AWS definitions.
The [AWS replay receipt](aws-recovery-receipt.json) records the two CloudWatch
omission fixtures, DynamoDB omission and explicit false, repaired controls, and
Terraform JSON cases. CloudWatch DELIVERY class and unresolved resource settings
stayed quiet. Full offline workspace conformance and exact static replay
passed with the previously recorded live API exclusions and historical ignore.
The first focused run exposed a JSON anchor on the resource type. The verified
build anchors each omission to the individual resource name.

The ledger adds 390 decisions across GCP Terraform, PHP frameworks, Go
frameworks, Bash, Rust, Java language and Spring rules, Flask, and Django.
Django scope adaptations demonstrate bound framework request and template
provenance. They are identified separately from byte-exact upstream samples.

## Seventh checkpoint

Detector source verified at `1395d33f8ff9b0f89ee9ef9de2638a04409be179`.
Shared PHP lowering now preserves request taint through the input argument of
the built-in `trim`, `ltrim`, and `rtrim` functions. An optional character mask
does not propagate to the result. Shadowed functions remain opaque.
The updated [PHP replay receipt](php-output-receipt.json) shows nine of nine
pinned positives for each rule and zero findings on the ten annotated clean
lines in each fixture. Three opaque filtering and escaping paths still report
incomplete coverage.

Full offline conformance passed with 2,113 tests and the previously recorded
live API exclusions and historical ignore. The exact native PHP rule ID was
also replayed using the test-built taint conformance executable. The CLI
SHA-256 was
`a473efb443a28f8aed3c7b21e622822c5ebec58aafefb7d87e09410ce9f1a7f8`.

The ledger adds 557 decisions spanning Terraform Azure and language,
generic rules, seven other language families, cross-language transport,
Java integrations, Kotlin, and Python language rules. The ledger now contains
1,881 detector decisions and 271 pending definitions. Fixture evidence
distinguishes upstream files, native controls, and scope adaptations. The
existing bidi check produced all six pinned findings but its ID was absent
from the catalog at this checkpoint.

## Eighth checkpoint

Detector source verified at `e9a7dd4d6cf6ab39d0b9a7ce411d1d51b7d9e6b6`. Shared Python CORS logic now recognizes
literal wildcard origins passed to bound FastAPI and Starlette middleware.
The byte-identical pinned FastAPI file reported both positive origins and
left its two trusted-origin controls quiet. A separate Starlette control
reports the tuple wildcard and leaves explicit origins, unresolved values
and mutated lists quiet. The native bidi catalog entry resolves through
both `rules list` and `rules describe`, and its detection still reports all
six pinned occurrences. The first combined check found that the bidi catalog
entry needed language and CWE metadata. Both are present in the verified
definition. Reproduce these results with
[replay-cors-and-bidi.py](replay-cors-and-bidi.py) and see the
[exact receipt](cors-and-bidi-receipt.json).

The last 271 decisions cover C, HTML, AWS JSON, Ruby Lambda, JavaScript,
TypeScript, AI inventory, and Python framework rules. The
[replay receipts](replay-evidence) distinguish pinned files, scope
adaptations, typed conformance, unrelated findings, and coverage issues.
They include 23 SAM registrations for the unchanged Python Lambda fixtures.
Registration yielded 22 exact native findings and four unsupported Python
flow notices. Raw TypeScript fixtures recorded unresolved sibling imports,
a JSX syntax error, and typed Promise provenance unavailable in their
isolated fixture tree. Existing scoped typed controls were run independently.
Fixture code was inspected statically.

The final ledger contains 327 covered, 772 partial, 631 gaps, and 422 out of
scope, with zero pending detector definitions. The starter template has its
own row. Reconcile the ledger directly with the pinned Git objects using
`python3 docs/semgrep-audit/verify-ledger.py <pinned-semgrep-checkout> --complete`
with PyYAML installed.

Full offline conformance passed with 2,114 tests and the same three live
API exclusions and existing ignored historical Promise check. The test-built
CLI reran exact replays for the handoff, Claude settings, Semgrep declarations,
Dockerfile, PHP output, AWS retention and recovery, and the final CORS and
bidi changes. The handoff replay uses an isolated writable cache. No standalone
build, live model review, or execution of upstream fixtures was used.

## Conditional reevaluation

The [conditional ledger](conditional-decisions.tsv) records how each pinned
definition applies and activates independently of the current native match.
The first tranche revisits all 422 prior exclusions from `677c80d`.
Work continues across the other 1,730 definitions. The original assessment
remains in Git history and the published inventory has the same path and
rule-ID keys.

The first tranche identifies 220 repository policies, 62 automatically
applicable checks, 37 advisory checks, 35 inventory checks, 48 obsolete
definitions, and 20 duplicates. Automatic checks require evidence of the
relevant technology and condition. Repository policies require explicit
configuration. Advisory and inventory candidates can be exposed on request.

Archived static receipts cover the [Terraform baseline](replay-evidence/conditional-terraform-receipt.json),
[AI and YAML](replay-evidence/conditional-ai-yaml-receipt.json), and
[language controls](replay-evidence/conditional-language-static.json).
Use `python3 docs/semgrep-audit/verify-conditional-ledger.py` to verify rows and
report the remaining count. Add `--complete` to require decisions for the
entire pin.

Three opt-in Terraform checks share path routing and typed provider evidence.
The [exact policy replay](terraform-policy-receipt.json) verifies AWS RDS
Multi-AZ, AWS load balancer deletion protection, and Google Cloud Storage
versioning against pinned files, policy-off, compliant, unrelated, and
unmatched-path controls. AWS matched all six pinned positives. The Google
fixture's omission matched directly. Its explicit false used an assignment
form that required adaptation to the provider's versioning block.

Full offline conformance passed with 2116 tests at detector source `66115e0fc59d5138317809eb5902659b2bbc6b57`.
The same three live API tests and existing ignored historical Promise test
were excluded. The conditional source diff produced nine medium design
findings, including existing aggregate functions and the new policy dispatch.
Static coverage also reports a local Clippy tool failure and unsupported
Rust analysis cases. The focused integration tests remain the evidence for
policy activation and exact native findings.

### Full pinned conditional ledger

All 2,152 detector definitions now have a second-pass decision. The
conditional ledger records 1,315 automatic checks, 589 repository policies,
94 advisories, 35 inventory candidates, 66 obsolete definitions, and 53
duplicates. Observed native coverage is 334 covered, 780 partial, 912 gaps,
and 126 intentionally unsupported. These totals include policy and advisory
coverage opportunities.

Fresh observations include the independent
[opt-in credential scan](replay-evidence/conditional-ai-gitleaks-receipt.json),
[artifact-policy controls](replay-evidence/conditional-artifacts-receipt.json),
[rule tool availability](replay-evidence/conditional-py-js-ts-tool-receipt.json),
and [Solidity bidi replay](replay-evidence/conditional-solidity-bidi.json).
Eight SDK-specific credential gaps now map partially to opt-in Gitleaks
generic signatures. Those signatures do not establish provider attribution
or a bound SDK call. The MCP command classification now requires MCP
provenance independently of a nearby language-level finding. The evidence
column distinguishes these fresh observations from carried-forward fixture
results.

`rules replay` now supports the `autoreview-terraform` tool key and reads
the policy from each committed snapshot. The
[Terraform replay suite receipt](terraform-condition-suite-receipt.json)
records policy-on versus policy-off snapshots and the pinned Cloud SQL
PostgreSQL explicit logging level. The automatic check detects an invalid
level on PostgreSQL and shares the typed Cloud SQL flag reader. Full offline
conformance passed 2,117 tests at detector source `afc8048`, with the
previously recorded exclusions and ignored historical case.

### Main integration review

The first main pull request run passed the required historical replay. The
macOS test job exposed a noncanonical temporary directory in the uv unit
test. The test now uses the same canonical root contract as production.
The Linux job passed its workspace tests and reached seven Clippy
diagnostics in existing native analyzers. The integration fixes preserve
iterator selection, parsing, and detection behavior, and the workspace
Clippy check passes with warnings denied.

AutoReview's static comparison to the original main found 37 high
findings, all in checked-in detector fixtures. It also reported incomplete
coverage on that broad comparison, mostly in Rust flow analysis. The
conditional source comparison found no high or blocker findings. The
Terraform routing refactor addresses the new dispatcher complexity finding.
Complexity findings on shared dispatch functions remain advisory.

## Detection-parity checkpoints

The first implementation checkpoint distills nine pinned Azure pricing
definitions into `terraform-azure-defender-standard-pricing-required`.
A repository can set the policy by Terraform path and Defender plan,
including the provider's default VirtualMachines plan. All nine annotated
Free occurrences reported in the byte-identical pins. Policy-off,
unselected-path, compliant and different-plan controls stayed quiet. The
generic pricing rule remains partial because AutoReview leaves unresolved
tier expressions undecided. [Exact Azure replay](azure-defender-pricing-receipt.json)

The second checkpoint adds one path-scoped PostgreSQL flag policy covering
six pinned Cloud SQL definitions. A shared typed flag reader distinguishes
missing, explicit, and unresolved declarations and is also used by the
existing Cloud SQL PostgreSQL and MySQL checks. The opt-in policy supports
required and forbidden values. All six pinned positives matched under
their respective settings, with clean, policy-off and excluded-path
controls quiet. [Exact PostgreSQL replay](gcp-postgres-flags-receipt.json)

The third checkpoint adds a shared explicit encryption-key reference policy
for AWS and Google Cloud resources. It distills 15 upstream definitions
with top-level provider key arguments. All 16 annotated omission positives
matched in static replay. Pinned declarations with explicit arguments,
nonmatching scopes, other resource types, and policy-off controls stayed
quiet. The check treats explicit null as omission and leaves key ownership
and effective deployed encryption to separate evidence.
[Exact encryption-key replay](explicit-encryption-keys-receipt.json)

The fourth checkpoint extends the explicit encryption-key policy to nested
provider blocks. Exact static replay matched all ten omissions across eight
pinned definitions. Bigtable remains partial when multiple cluster blocks are
present. The same detector ID serves both direct arguments and nested blocks.
[Exact nested encryption-key replay](nested-encryption-keys-receipt.json)

The fifth checkpoint detects missing `max_tokens` on statically resolved
Anthropic Messages calls in JavaScript, TypeScript and Python. The pinned
positives report and both pinned clean calls stay quiet. The mappings remain
partial because the upstream syntax can also match unrelated clients, while the
native rule checks SDK ownership and requires a resolved argument shape.
[Exact Anthropic Messages replay](anthropic-required-budget-receipt.json)

The sixth checkpoint reuses the Dockerfile command parser for one scoped
package-upgrade policy covering APK, APT, DNF, YUM, and Zypper. Configure
`artifactChecks.dockerfilePackageUpgrades` with a list of scopes containing
`paths` and optional `includeTargeted`. With the policy on, global upgrades
report by default. Enable `includeTargeted` to report package-specific upgrades
in the same scope. All eleven pinned positives report. The mappings remain
partial for unresolved commands and unrecognized flags.
[Exact Dockerfile upgrade replay](dockerfile-package-upgrades-receipt.json)

The seventh checkpoint adds one database backup policy for selected ElastiCache
Redis clusters, Azure PostgreSQL Flexible Servers, and primary Google Cloud
SQL databases. Exact replay matched five pinned positives from three
definitions. The ledger records provider-specific exclusions for unsupported
nodes, restore and replica modes, and unresolved declarations.
[Exact database backup replay](database-backups-receipt.json)

The eighth checkpoint uses two path-scoped Kubernetes policies for effective
`runAsNonRoot` and per-container `readOnlyRootFilesystem`. It shares path scope
validation with Terraform and Dockerfile policies. Replay matched all six
pinned definitions. The five non-root mappings remain partial because the
native check consolidates omissions that Semgrep distributes across sibling
rules, including some cases labeled clean for an individual upstream rule.
[Exact Kubernetes workload replay](kubernetes-workload-policies-receipt.json)

The ninth checkpoint extends `autoreview rules replay` to Dockerfile and
Kubernetes native rules. Two labeled cases left artifact contents identical
and changed only the snapshot policy. Both rules matched their labels with
zero extra or missed findings.
[Artifact activation replay](artifact-policy-activation-receipt.json)

The tenth checkpoint extends the existing explicit encryption-key policy to
AWS EBS snapshot copies, FSx file systems, Image Builder components, Kinesis
streams, Redshift, and S3 objects and copies. It matched all nine pinned
omissions. Lustre remains partial because only persistent deployments support
the provider's key argument. The malformed sibling definition remains a
separate ledger entry.
[Exact additional AWS encryption-key replay](aws-extra-encryption-keys-receipt.json)

The eleventh checkpoint adds one scoped Google Cloud logging policy for Cloud
Storage access logs, Data Fusion logging, GKE intranode visibility, and subnet
flow logs. All five pinned positives report. The GKE and subnet mappings
remain partial for Autopilot defaults and unsupported proxy-only subnet
purposes. The GKE rule checks visibility and does not infer flow log delivery.
[Exact GCP logging replay](gcp-logging-receipt.json)

The twelfth checkpoint adds scoped Docker Compose policies for
`no-new-privileges` and a read-only root filesystem. All four positives
from two definitions report. Clean services, selected writable mounts
on read-only roots, excluded paths, and disabled policies stay quiet.
The check resolves local YAML merges. Compose `extends` needs separate
evidence for the effective service.
[Exact Compose hardening replay](compose-hardening-receipt.json)

The thirteenth checkpoint separates obsolete Azure SQL and Storage TLS
literals from a scoped requirement to declare the minimum explicitly.
All pinned obsolete values report automatically. Both pinned omission
cases report with the policy on. Modern AzureRM defaults to TLS 1.2.
[Exact Azure TLS replay](azure-terraform-tls-receipt.json)

The fourteenth checkpoint adds Docker Compose to `autoreview rules replay`.
Both Compose hardening rules passed a two-snapshot test that changes only
the committed policy. The Compose manifest is identical in both snapshots.
[Compose activation replay](compose-policy-activation-receipt.json)

The fifteenth checkpoint adds YUM to the Dockerfile cache layer analysis.
The pinned install without cleanup reports. Both pinned cleanup variants
and supplemental cleanup and mount controls stay quiet. The generic
upstream pattern can match commands that do not populate the cache.
[Exact YUM cache replay](yum-cache-receipt.json)

The sixteenth checkpoint adds a path- and resource-scoped policy for
disabled Azure public endpoints. All ten pinned positives report across
five definitions. Provider defaults, literal enables, and disabled
settings are distinguished. Private connectivity and firewall behavior
remain separate checks.
[Exact Azure private endpoint replay](azure-private-endpoints-receipt.json)

The seventeenth checkpoint shares SDK receiver and argument resolution across
Anthropic Messages and OpenAI Chat Completions. Both pinned OpenAI omissions
report when the project requires output budgets. Both Anthropic positives
still report under the default configuration. The OpenAI rule accepts the
current `max_completion_tokens` key and legacy `max_tokens`.
[OpenAI exact replay](openai-output-budget-receipt.json) · [Anthropic regression replay](anthropic-regression-receipt.json)

The eighteenth checkpoint adds two contextual Django checks. The JSON
response rule matches both unmodified pinned positives for a bound
`HttpResponse` serving JSON. The QuerySet rule matches two of three
pinned shapes after a Django model declaration establishes the receiver.
The third shape calls `get()`, which returns a model instance. Both
mappings remain partial.
[Exact and adapted Django replay](django-query-response-receipt.json)

The nineteenth checkpoint makes `rules describe` show repository activation
guidance for conditional framework rules. The catalog exposes the same
`artifactChecks` setting used by the OpenAI replay.

The twentieth checkpoint adds independently selectable Windows Azure App
Service channels for detailed errors, failed requests, and HTTP access logs.
Exact replay matched eight positives from three pinned definitions. Empty
HTTP logging blocks leave both provider destinations disabled, which is
recorded as a semantic difference.
[Exact App Service logging replay](azure-app-service-logging-receipt.json)

The twenty-first checkpoint adds an opt-in default Django REST framework
throttling policy. The pinned file is replayed with its original bytes at
a settings module path. The final assignment reports on line 16. The
first, complete assignment is replayed separately as a clean control.
[Exact DRF throttling replay](drf-default-throttling-receipt.json)

The twenty-second checkpoint shares the Python SDK receiver model with
the literal-loop check. It matches the pinned OpenAI request in a
`while True` loop. The pinned break branch is also replayed as a separate
reachable control. That checkpoint left Gemini and nested control flow unresolved.
[Exact Python SDK loop replay](python-ai-loop-receipt.json)

The shared Python SDK loop check also resolves legacy Gemini models and
current synchronous and asynchronous Gemini clients. The
[exact Gemini loop replay](gemini-loop-receipt.json) confirms the original
pinned positive, supplemental Gemini positives, and reachable clean controls.
The mapping remains partial for computed bounds, unresolved receivers, nested
control flow, and helper-mediated cancellation.

The Gemini checkpoint passed 2,139 offline workspace tests and strict Clippy.
The three live API tests and the previously ignored Promise-history case were
excluded. The test-built CLI matched the pinned fixture without executing
it. Static changed-line review reported zero findings and 250 incomplete
analysis entries, primarily in existing call-sequence analysis.

### Python constructor rules

The shared Python resolver can prove an import used after its declaration in
the same conditional suite. Dask's opt-in encryption rule uses that proof for
the raw pinned False override. The AES rule detects an empty key on a bound
PyCryptodome constructor. The original fixture misspells the import, and the
[exact constructor policy replay](python-constructor-policy-receipt.json)
records the separate import correction and the quiet original. Both rules
also replay against policy, runtime configuration, and shadowing controls.

### Django model field nullability

Three independent policies share resolved, final Django model fields. The
[exact field policy replay](django-field-policy-receipt.json) verifies each
policy alone, all enabled, and all disabled. It includes six committed
snapshot pairs through catalog-driven framework replay. The existing
blank-unique CharField detector stays active with the policies off.

### Python file I/O

The [exact file I/O replay](python-file-io-policy-receipt.json) checks Python
text opens with and without the encoding policy, and read-only writes through
a proven preceding binding or context manager. It preserves both pinned
fixtures and uses separate valid examples to isolate the relevant conditions.
The file-handle check shares context-manager binding with the database rules.

The consolidated detector source `4c981ec` also replayed the Gemini, Python
constructor, and Django field cases using the same test-built CLI. The
standard offline workspace verification excludes three live API tests and
the existing ignored Promise-history case.

### Python standard-library compatibility

An explicit Python version floor routes one native rule across 20 pinned
standard-library compatibility definitions. The [exact version replay](python-stdlib-policy-receipt.json)
records 21 hits at 3.5, 18 at 3.6, and zero at 3.7, 3.10, and with the
policy disabled. It hashes both raw upstream files, records the 3.7 syntax
error, and checks valid bound adaptations and clean runtime guards. API
versions were verified against CPython's 3.6 and 3.7 release notes.

The [receiver and guard replay](python-stdlib-origins-receipt.json) extends
six mappings through proven SSL context factories, text opens, private
keyword dictionaries, and qualified imports. It records 19 exact findings at
3.5 and 11 at 3.6 across 37 probes, with zero at 3.7 or with no version floor.
The controls exercise same-receiver feature checks, compound version guards,
local shadowing, binary files, and streams whose runtime type is unknown.
Exception fallback and preceding early-return cases still report. The
replay records three unrelated Flask flow coverage diagnostics per run.

### Python collection and class behavior

The [exact Python correctness replay](python-core-correctness-receipt.json)
verifies the two pinned list-precedence cases and the opt-in inheritance
collision. Valid set construction and explicit hashing adaptations isolate
the defects from invalid constructor arguments and legal unhashable class
declarations. The receipt also checks grouped expressions, distinct tuples,
shadowed names, explicit overrides, and cooperative base methods.

### JavaScript and TypeScript expression correctness

The [exact expression replay](javascript-expression-receipt.json) verifies
bound template placeholders, stable self-equality, private module writes,
and explicit policy for serialized object keys. The native checks reported
10 findings with the serialization policy disabled and 20 with it enabled
across the JavaScript and TypeScript controls. The receipt preserves the
raw fixtures and records why the adapted cases establish stronger evidence.

### Azure App Service and GKE requirements

Two native policies share typed path, resource, and requirement selection.
The [Azure replay](azure-app-service-requirements-receipt.json) verifies nine
pinned definitions for HTTP/2, client certificates, managed identity, and
platform authentication. The [GKE replay](gke-operations-policy-receipt.json)
verifies thirteen definitions covering node management, image type, labels,
Secure Boot, observability, VPC-native networking, Binary Authorization,
metadata server, and Google Groups RBAC. Both replays check policy-off,
nonmatching paths and resources, and independent provider-shaped controls.

The [GKE IP endpoint replay](gke-control-plane-receipt.json) verifies the
existing unrestricted IP control-plane rule against three separate pins.
The authorized-networks omission stays quiet without evidence of a public
endpoint. Explicit modern and legacy public IP endpoints without an
allowlist report. Restricted allowlists, DNS-only configurations, and
unresolved controls stay quiet.

The integrated GKE detector source was verified at
`3d1e6fbe4e720de4d79baded8385b31f08c4a510` with 2,145 offline tests and
strict workspace Clippy. The three live API tests and existing ignored
historical Promise test were excluded. The test-built CLI reproduced
the GKE scope cases, the separate IP endpoint replay, and the Pyramid
CSRF regression fixtures.

### AWS service requirements and Google Cloud IAM

The [AWS service replay](aws-service-requirements-receipt.json) verifies eight
pinned definitions for ECR, RDS, load-balancer logs, Config aggregation, and
KMS. The [Google Cloud IAM replay](gcp-iam-repository-policy-receipt.json)
verifies twelve definitions, including four already detected by the existing
basic-role rule. The new IAM policy uses bound default service accounts and
public Cloud Run Invoker grants, preserves condition evidence, and records
adaptations where the pinned resources use invalid identities or Viewer.

### Azure deployment requirements

The [Azure deployment replay](azure-deployment-requirements-receipt.json)
covers nine pinned definitions and current provider controls for AKS,
managed disks, Data Explorer, VM scale sets, Synapse, and network
interfaces. The policy selects requirements by repository scope. For scale
sets, it distinguishes automatic platform image upgrades from Windows guest
updates. The receipt documents the two pinned cases where that distinction
changes the result.

### Semgrep rule authoring policies

The [language replay](semgrep-canonical-language-receipt.json) covers 13
pinned alias definitions, with raw rule declarations and independent
controls. The [registry and message replay](semgrep-registry-metadata-receipt.json)
covers 14 definitions, including JSON references and license ownership.
Nine pinned metadata fixtures have null formulas. Separate line-preserving
adaptations verify the metadata conditions on recognizable rules.

Select authoring checks per repository path in `.autoreview/config.yaml`.

```yaml
artifactChecks:
  semgrepAuthoring:
    - paths: ["rules/**/*.yaml", "rules/**/*.yml"]
      checks: [canonicalLanguages, category, references, singleLineMessage]
    - paths: ["registry-owned/**/*.yaml"]
      checks: [registryManagedLicense]
```

The language check uses the pinned style, including `hcl`. The current
Semgrep registry uses `terraform` as its canonical ID and still accepts
`hcl`. The license requirement applies where the publishing registry owns
that field.

The [taxonomy replay](semgrep-taxonomy-format-receipt.json) adds two registry
format checks. It covers the pinned CWE and OWASP authoring examples,
edition-stamped OWASP entries in YAML and JSON, and stricter rejection of
partial tags. It evaluates the declared format without checking taxonomy
availability, CWE suitability, or engine version.

The [registry option replay](semgrep-registry-options/receipt.json) checks
exact CWE IDs and engine option keys in the configured YAML rule paths.
Set `disallowedCweIds` to the numeric IDs disallowed by the target registry.
Set `allowedOptionKeys` to the exact option names accepted by the selected
engine version. An empty option list rejects all explicit option keys.
Overlapping scopes combine their configured IDs and option keys.

### React localization policies

The [React localization replay](react-localization-receipt.json) checks
five pinned definitions under independently scoped key and visible-text
policies. Four upstream fixtures omit imports. The receipt retains their
raw bytes and records the import adaptations needed for bound API
evidence. The unmodified JSX example matches on visible text. A repository
can enable these checks on specific React paths.

```yaml
artifactChecks:
  reactLocalization:
    - paths: ["src/**/*.tsx"]
      checks: [i18nextKeyFormat, unlocalizedUserText]
      selectionLabelHooks:
        - module: "./useSelect"
          name: useSelect
```

### Django 2.0 migration

The [Django 2.0 replay](django-2-0-compatibility-receipt.json) covers
five pinned definitions for removed imports and methods. The original
fixture supplies eight exact import hits. Four definitions use bound
supplemental cases for real Django receivers. Overrides, recognized legacy
guards, and supported replacements stay quiet.

Set `artifactChecks.djangoMinimumVersion: '2.0'` in
`.autoreview/config.yaml` to check source against the supported version.
The API replacements follow the [Django release notes](https://docs.djangoproject.com/en/2.0/releases/2.0/#features-removed-in-2-0).

### Compute Engine requirements

The [Compute Engine replay](gcp-compute-requirements-receipt.json) covers
five pinned definitions across instance and template IP forwarding,
external addresses, and project OS Login. The scope is configured under
`artifactChecks.terraformPolicies.gcpComputeRequirements`. Externally
addressed interfaces are identified by their IPv4 or IPv6 access blocks.
This keeps private interfaces clean even on the default network.
The receipt also verifies regional templates, explicit instance overrides,
complete project metadata, dedicated metadata items, and Terraform JSON.

### Pyramid cookie policies

The [Pyramid cookie replay](pyramid-cookie-policy-receipt.json) covers
seven pinned definitions. Separate scopes can check Secure, HttpOnly,
response SameSite, and authentication-ticket SameSite. The response check
accounts for WebOb's default flags and keeps deletions and unresolved
options quiet. An omitted AuthTkt SameSite uses Pyramid's Lax default.
Approved development and cross-site flows can stay outside the scope.

```yaml
artifactChecks:
  pyramidCookies:
    - paths: ["src/**/*.py"]
      checks: [secure, httpOnly, sameSite, authTktSameSite]
```

### Pyramid CSRF policy

The [Pyramid CSRF replay](pyramid-csrf-policy-receipt.json) covers three pinned
definitions with one opt-in native rule. The raw positives matched at line 7
and the clean annotations and fixed copies stayed quiet. The same rule passed
independent selection of each check, combined configuration, policy-off, and
nonmatching path cases. The detector follows resolved Pyramid imports,
Configurator aliases and annotations, and the untyped callback pattern with a
preceding Pyramid storage-policy registration on the same receiver.

The fourth pin uses `check_origin` as a view setting. Pyramid has no built-in
per-view setting by that name. A custom view predicate or deriver can assign it
application-specific behavior. Both corresponding fixtures stay quiet in the
replay. [Pyramid view configuration](https://github.com/Pylons/pyramid/blob/2.0.2/src/pyramid/config/views.py#L241-L268)

Strict workspace Clippy and the exact fixture replay passed at detector source
`0ead52e92d528faa91169000105fbb16621b7835`. The test-built static review
reported medium design findings and incomplete coverage for Rust call-sequence
and Python flow cases. The exact-ID replay had complete analysis coverage.

### Google Cloud service configuration

The [service configuration replay](gcp-service-configuration-receipt.json)
covers eight pinned definitions under `gcpServiceConfiguration`. It checks
Cloud Build and Dataflow worker addresses, Data Fusion networking and
monitoring, Dataproc node addresses, subnet Private Google Access, and
Cloud SQL public IPv4. The IPv6 fixture's boolean value stays quiet because
the provider expects a string mode. The supplemental fixture verifies
`DISABLE_GOOGLE_ACCESS` and both allowed enabled modes. The pinned legacy
Vertex notebook resource has a documented retirement constraint.

### OCaml portability

The [OCaml replay](ocaml-portability-receipt.json) checks four pinned definitions
with the opt-in `ocaml-portability-policy`. The read and write mode checks
accept explicitly chosen modes, including the pinned text-mode controls. The
CRLF check covers direct raw line returns. The temporary-path check requires
a filesystem path operand. Independent controls cover normalization, shadowed
names, and scope exclusions.

```yaml
artifactChecks:
  ocamlPortability:
    - paths: ["src/**/*.ml"]
      checks: [normalizeCrlfInput, explicitInputMode, explicitOutputMode, platformTempDir]
```

The integrated Google Cloud and OCaml detector source
`df106b9091773c902410ffef7629f27788957bca` passed 2,145 offline tests
and strict workspace Clippy. The three live API cases and the pre-existing
ignored historical Promise test were excluded. The test-built CLI verified
both exact replays and repeated the thirteen pinned GKE policy definitions.

### GitHub CI declarations

The [GitHub CI replay](github-ci-declarations-receipt.json) checks workflow-wide
secret references, reusable workflow secret inheritance, push branch
declarations, and Dependabot version-update cooldown. The evidence records
both original line anchors and staged document offsets. Three cooldown
fixtures gain a required schedule after the marked line. The provider's
three-day default is used when a supported version-update declaration omits
the cooldown. Security updates follow their separate GitHub policy.

```yaml
artifactChecks:
  githubActionsDeclarations:
    - paths: [".github/workflows/release*.yml"]
      forbidWorkflowSecretEnv: true
      allowedInheritedSecretWorkflows: ["./.github/workflows/shared-trusted.yml"]
    - paths: [".github/workflows/semgrep*.yml"]
      requirePushBranchAllowlist: true
  dependabotMinimumCooldownDays: 7
```

The integrated source `3d921d5ebc1ae95425ec9b5659d7d04d28739ca4` passed
2,145 offline tests, strict workspace Clippy, and 22 exact static replay cases
with the test-built CLI. The replay verifies thresholds three and seven,
including policy-off, unmatched workflow scopes, and invalid values.

### Azure security notifications

The [Azure notifications replay](azure-security-notifications-receipt.json)
covers seven pinned declarations through `azureSecurityNotifications`.
The scope selects Defender contact fields or SQL alert settings. Both
AzureRM SQL administrator field spellings are recognized. A disabled
SQL policy reports once when several selected checks apply, and an omitted
disabled-category set follows the provider's empty-set behavior on creation.
The older Defender contact resource leaves severity selection external.

The integrated source `9ba045fc64d261820a7635d3b201475596ebdeef` passed
2,157 offline tests and strict workspace Clippy. The test-built CLI replayed
the Azure policies and all 22 GitHub declaration cases.

### Django model fields and relation IDs

The [model-policy replay](django-model-policy-receipt.json) compares five
pinned definitions and their controls. Select known monetary fields by
repository path, model name, and field name.

```yaml
artifactChecks:
  djangoDecimalMoneyFields:
    - paths: ["billing/models.py"]
      models:
        Invoice: ["total", "tax"]
```

The decimal policy checks final persisted Django fields, including fields
declared with a constructor alias. The nullability replay keeps unsupported
integer keyword arguments and overwritten text fields quiet. The foreign-key
rule can establish an imported model through the review snapshot. It links
the query, related field definition, and ordinary ID declaration when
recommending a direct stored-ID read.

The integrated workspace run passed 2,157 offline tests and strict Clippy.
Three live API tests were skipped and one existing historical replay stayed
ignored. Both Django receipts use the test-built CLI from that run.

### AWS observability declarations

The [AWS observability replay](aws-observability-receipt.json) covers four
pinned definitions using the existing AWS service policy rule. Paths and
resource types select deployments that require the corresponding settings.

```yaml
artifactChecks:
  terraformPolicies:
    awsServiceRequirements:
      - paths: ["infra/*.tf"]
        checks: [rdsLogExports, eksControlPlaneLogs, lambdaActiveTracing, ssmSessionLogProtection]
```

EKS requires API server and audit logs. The RDS policy applies to supported
standalone instances and allows inherited logging settings to be evaluated
with the source database. The Lambda policy requires Active tracing on
selected functions. The SSM check verifies named encrypted destinations in
static Standard_Stream documents. Runtime delivery and encryption remain
dependent on deployed destination settings.

The integrated workspace suite passed 2,157 offline tests and strict Clippy.
The test-built CLI replayed both the four new mappings and the eight prior
AWS service definitions. Three live API tests were skipped and one existing
historical replay stayed ignored.

### OCaml input and comparison policies

The [source-policy replay](ocaml-source-policy-receipt.json) checks four
standard library policies and both physical comparison operators. Configure
the relevant source files under the two independent settings.

```yaml
artifactChecks:
  ocamlInputSecurity:
    - paths: ["src/ingress/*.ml"]
      checks: [strongDigests, noMarshalInput, containedPathSuffixes, literalShellCommands]
  ocamlStructuralEquality: ["src/value/*.ml"]
```

The path-suffix check identifies plain literal paths that leave the base
lexically. Filesystem resolution, dynamic inputs, and symlinks require
separate evidence. The shell check covers the two standard string shell
APIs and preserves argument-vector execution. For local exception handlers,
the OCaml 4.14 and 5.4 compiler translates a direct raise of the caught
variable as a re-raise. The corresponding pinned rule therefore needs
separate evidence for aliases or deferred raises that can lose the stored
backtrace.

### Kubernetes container security contexts

The [SecurityContext replay](kubernetes-security-context-receipt.json)
compares exact native labels and source lines across the pinned manifests,
their fixed variants, and independent controls. A repository can require
the explicit Linux escalation flag and non-root enforcement in selected
workloads.

```yaml
artifactChecks:
  kubernetesDisallowPrivilegeEscalation: ["deploy/**/*.yaml"]
  kubernetesRunAsNonRoot: ["deploy/**/*.yaml"]
```

The omission rule handles absent or null escalation settings. The automatic
rule handles explicit true. Privileged and SYS_ADMIN workloads need other
changes before the false flag can take effect. The non-root policy follows
Pod and container precedence on Linux and Windows and detects known
conflicting identities. The privileged and seccomp mappings follow the
typed Kubernetes API for container fields and profile objects.

The combined workspace run passed 2,157 offline tests and strict Clippy.
Three live API tests were skipped and one existing historical test stayed
ignored. The test-built CLI repeated the eight OCaml cases, the previous
OCaml portability replay, and the five exact Kubernetes cases.

### Azure Key Vault object policies

The [Key Vault object replay](azure-key-vault-requirements-receipt.json)
checks seven pinned definitions, including three that share native checks
with independently replayed definitions. The scope selects secret content
type, key or secret version expiration, and hardware-backed keys. Rotation
intervals apply to future versions. Provider validation of date syntax and
vault hardware tiers remains separate.

### Dockerfile package archives

The [archive replay](dockerfile-package-archives-receipt.json) distinguishes
APT package lists, downloaded APT and Zypper archives, and Zypper repository
metadata. Enable `dockerfileAptRetainedArchives` for paths where the APT
configuration retains downloads. A clean operation must follow the final
producer in the same successful layer. A mount covering the archive
directory supplies an independent clean control.

The combined workspace run passed 2,157 offline tests and strict Clippy.
Three live API checks were skipped and an existing historical test was
ignored. The test-built CLI replayed the Key Vault policy cases, the
archive cases and the previous Dockerfile controls.

### AI SDK request attribution

Select the files that originate end-user requests under
`artifactChecks.aiSdkAttribution`. The [request replay](ai-sdk-attribution-receipt.json)
checks OpenAI Responses `safety_identifier` and Anthropic Messages
`metadata.user_id` with independent policy controls.

```yaml
artifactChecks:
  aiSdkAttribution:
    - paths: ["services/end_user/**/*.py", "services/end_user/**/*.ts"]
      checks: [openAiResponsesSafetyIdentifier, anthropicMessagesUserId]
```

Native findings require a resolved SDK client and a missing, null, or blank
attribution field. Unknown object spreads, custom endpoints and unrelated
receivers stay quiet. Runtime identifier stability and privacy require
separate evidence. OpenAI documents the optional legacy `user` field and
the distinct roles of the safety identifier and cache key.

The integrated workspace run passed 2,157 offline tests and strict Clippy.
Three live API tests were skipped and one existing historical test stayed
ignored. All six exact Python and JavaScript cases passed without a coverage
issue. Supplemental TypeScript cases passed their exact assertions and
recorded the separate typed-promise analyzer limitation for bare fixtures.

### Google Cloud storage protection

The [storage protection replay](gcp-storage-protection-receipt.json) checks
five pinned definitions. Select the relevant resources under
`artifactChecks.terraformPolicies.gcpStorageProtection`.

```yaml
artifactChecks:
  terraformPolicies:
    gcpStorageProtection:
      - paths: ["infra/production/*.tf"]
        checks: [bootDiskCustomerKey, computeDiskCustomerKey, bigtableClusterKmsKey, kmsPreventDestroy, bucketUniformAccess]
```

The disk checks distinguish source disks and resource-specific key attributes.
Bigtable checks each declared cluster. The Terraform lifecycle check establishes
the local deletion guard, and uniform access checks the bucket declaration.

### Azure Web and Function App access

The [App Service access replay](azure-app-access-receipt.json) checks platform
authentication, system-assigned managed identity, client certificate modes,
and literal universal CORS origins in current and legacy AzureRM resources.
The checks use `artifactChecks.terraformPolicies.azureAppServiceRequirements`.
An app can have platform authentication enabled while its request policy
continues to allow anonymous traffic.

### .NET structured logging and pipe values

The [.NET API replay](dotnet-api-correctness-receipt.json) compares four
pinned definitions with typed controls. Structured logging resolves the
supported Microsoft logging calls and typed Serilog and NLog bindings.
The RegionInfo check follows stable local streams through synchronous
named and anonymous pipe writes. Use an explicit culture name or region
property according to the wire contract. TLS guidance distinguishes a
requested trust-list flag from effective advertisement on the deployment
platform.

The integrated detector run passed 2,159 offline workspace tests and strict
Clippy. Three live API tests were skipped and the existing historical replay
stayed ignored. The test-built CLI verified 14 scoped Google Cloud hits, 16
scoped Azure access hits, independent clean and policy-off controls, the
.NET exact lines, and the App Service and Dockerfile regression suites.

### AWS network declarations

Use `artifactChecks.terraformPolicies.awsNetworkRequirements` to select
the deployment paths and applicable resource types for cross-zone load
balancing, public IPv4 association, security group descriptions, subnet
public IPv4 defaults, and Transfer Family public endpoints. The
[exact replay](aws-network-requirements-receipt.json) records 35 scoped hits,
including all 23 pinned declaration positives. Policy-off, path-excluded,
and resource-excluded controls stay quiet. Network ACL policy still needs
subnet association, protocol, address family, and rule-priority evidence.

### Bun and Poetry dependency cooldowns

Set `artifactChecks.dependencyReleaseAge.bunMinimumDays` or
`poetryMinimumDays` to a positive number of days. The policy checks the
root configuration of a supported project, converting the Bun threshold
to seconds. The existing explicit-zero checks remain automatic. The
[exact replay](package-release-age-receipt.json) records omissions, short
values, wrong types, a valid threshold, older versions, and policy-off
behavior. Audited results describe the local declarations. Global settings,
environment overrides, and registry upload metadata require separate evidence.

### Effective React localization values

The [exact replay](react-ui-correctness-receipt.json) preserves the pinned
localization hits and verifies stable aliases, fallback arrays, effective
Material UI labels, and the supported Notistack message APIs. The check
uses the last reliably resolved JSX label. A later spread with unknown
contents prevents a finding on an earlier label. The separate React state
and prop-forwarding cases document their remaining constraints.

### Python value origins

The [exact replay](python-value-origins-receipt.json) preserves 59 native
finding locations and adds 11 across stable Python defaults, generated
attrs fields, string identity, and repeated primitive tests. Container
origins are resolved at declaration time. A separately rebound name does
not alter an already-captured default. Unknown calls and closures with
locally captured state stay quiet. The replay also records the existing
initializer rule and its remaining limits for alias returns.

### Go constant values and build targets

The [exact replay](go-stdlib-receipt.json) verifies three mapped
definitions through decoded Go literals, package string constants, local
bindings, and explicit architecture or runtime constraints. A numeric
conversion outside int32 stays quiet on a known 32-bit-only target when
Atoi rejects the input. The [controls-only replay](go-stdlib-controls-receipt.json)
preserves 11 exact findings and permits host Go linting without the raw
fixture's unresolved imports. It records the separate typed Go analysis
limitation. The file permissions, channel ownership, and detached task
fixtures document three remaining coverage gaps.

### Semgrep declarations and registry drafts

The [declaration replay](replay-semgrep-declarations.py) verifies both
repeated rule IDs at pinned lines 18 and 48 and both repeated patterns at
lines 6 and 9. Each native finding links to another occurrence. The
unchanged pinned inputs omit `languages`, and the repaired controls
produce no findings under the corresponding ID. The duplicate-ID check
looks at one YAML rule sequence at a time. The duplicate-pattern mapping
remains partial because it compares concrete positive siblings within
supported legacy search formulas.

The same replay checks missing `languages` and missing `message` on
recognizable rules, with both pinned findings at line 3. It checks each
field independently and verifies the repaired inputs and clean siblings.

The [registry metadata replay](replay-semgrep-registry-metadata.py)
checks confidence, impact, likelihood, subcategory, and registry-managed
license on the original drafts and their completed search formulas. A
draft must declare a valid rule header and a direct null `patterns`
value. Registry checks still require their corresponding opt-in path scope.

### Apex governor operations in loops

The [Apex platform-call replay](apex-governor-loops/README.md) verifies
native DML, dynamic SOQL and SOSL, email, async submission, and approval
operations in repeated loop regions. The metered-operations mapping
records the difference between the pinned approval request constructors
and the native findings on actual approval operations.

### Apex platform configuration

The [Apex platform configuration replay](apex-governor-loops/README.md)
verifies fixed Crypto keys and IVs, concrete cleartext `HttpRequest`
endpoints, and hard-coded Salesforce instance URLs. Findings redact the
configuration literals. The URL mappings document the remaining differences
for comments, custom-object fields, and unconsumed strings.
