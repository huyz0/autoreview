# Find and configure review rules

Use `autoreview rules describe RULE_ID` to look up a built-in rule by its ID.
The command shows its description, a fix example, and related
settings such as its declared severity or default threshold. Add `--json`
for use in a script. For a saved finding, `autoreview explain FINDING_ID`
shows the reasoning for that finding and the backing rule definition when
AutoReview can resolve it.

```sh
autoreview rules list --json
autoreview rules list --subcategories reliability
autoreview rules describe go-copy-into-nil-slice
autoreview diff --base origin/main --head HEAD --static-only --changed-lines
```

`--static-only` runs deterministic analysis without the model stages.
`--changed-lines` limits findings to changed lines, including supporting
locations. To focus a review on a
category, pass an aspect such as `--aspects correctness`. Use the same base,
head, and flags before and after a settings change so you can compare the
results.

PHP syntax checks run on changed `.php` files using `language: Php` in
pattern rules. The bundled rules check phpinfo, legacy mcrypt calls,
cleartext FTP connection setup, explicit cURL peer verification disablement,
and `empty` on a boolean expression. PHP taint analysis remains a separate
capability.

C# syntax checks run on changed `.cs` files. The built-in serializer rules
cover zero-argument constructions with an in-scope namespace import or an
explicit `global::` type. They use file-local syntax and leave project-wide
symbol resolution to a C# compiler.

C syntax checks run on changed `.c` files. The standard-library rules look
for direct calls to `gets`, `atoi`, `atol`, or `atoll` with the
corresponding system header in the file. They skip ambiguous same-file bindings.
The duplicate `goto` rule relates both jumps so a change to either can be
reported in a diff review.

HTML document checks run on changed `.html` and `.htm` files. They flag
misspelled `https-equiv` meta attributes and navigation links with explicit
`http://` destinations, excluding localhost and standard loopback addresses.

Elixir syntax checks run on changed `.ex` and `.exs` files. The built-in
rules cover selected Bitwise and Calendar deprecations and suggest fusing
adjacent Enum transformations when the callback and error order can be preserved.

Solidity syntax checks run on changed `.sol` files. The block-hash check
covers direct current-height calls and simple decimal arithmetic with a
compatible Solidity 0.8 pragma outside `unchecked` blocks. The revert
message advisory looks for plain ASCII reasons longer than 32 bytes.

Python condition checks flag direct string literals in branches, equality
comparisons with the same name on both sides, and truthiness guards before
an equality check for zero on the same value. The self-comparison advisory
excludes assertions and comparison methods. If a value might be NaN or use
custom equality, review the intended comparison before changing it.
Python duplicate-key checks compare literal keys by value in dictionary
displays and literal pair sequences passed to the builtin `dict`. The
branch checks report repeated literal conditions or names with an
immediately preceding literal assignment. They also report identical
single statements. Consolidating branches can still change
the effects of evaluating a condition.

The Go template rule follows request strings through local assignments,
simple branches, concatenation, and bound formatting calls. It reports
conversions to trusted `html/template` types and links the request read.
Closures, indirect writes, and request aliases through other functions
require separate evidence.

The attrs check reports mutable defaults on proven generated fields.
Class variables, per-instance factories, and unresolved constructors stay
outside the check. The Django save check reports overrides that only
prepare declared model fields before returning implicitly.

SQLAlchemy checks report discarded DELETE statement builders and a
`len(query.all())` count on a proven ORM query. SQL row counts can differ
from the number of distinct ORM entities materialized by a query.
The filter check uses declared SQL columns to distinguish Python operators
from SQLAlchemy comparison and Boolean expression builders.

Go condition checks flag unshadowed boolean constants in if conditions,
stable predicates repeated in immediate else-if branches, and identical
single statements in both branches. The identical-branch diagnostic
preserves the distinction between duplicate statements and a condition
whose evaluation has effects.
The Go narrowing check links a literal `strconv.Atoi` input to an
`int16` or `int32` conversion after a local error check. It reports values
that exceed the destination range when parsing succeeds.
The stored closure check finds callbacks appended to a returned slice
when they take the address of a reused range variable. It checks
assignment-form loops and uses the enclosing module's Go version for
short declarations.

Java transport checks report obsolete protocols in a literal JSSE client
protocol list and a literal request for unsafe renegotiation. The effective
configuration also depends on provider support, disabled algorithms, and
when JSSE is initialized.

Java cryptography checks cover literal transformation names on bound JDK
Cipher and SSLContext calls. The weak-hash rule resolves JDK MessageDigest,
Commons Codec DigestUtils, and Guava Hashing calls.
The JCA checks for DES, Triple DES, and unpadded RSA also cover Kotlin
with resolved `Cipher` or `KeyGenerator` receivers. The algorithm checks
distinguish single DES from Triple DES in both factory methods. Padding
is checked on `Cipher.getInstance` calls.

The Express view check follows request fields into the view name at a
literal route registration. It resolves the response parameter for inline
callbacks and local named handlers. A fixed view can still receive separate
template data. The same request and response bindings support CORS and
X-Frame-Options checks on statically named headers and distinguish fixed
server policies from request-selected values.

The Express redirect check uses those route bindings to follow request
fields to the destination in `res.redirect`. It supports the default
status and a known redirect status in the first argument. Fixed local prefixes and
absolute origins may still carry request values in the path or query.
Exact allowlists must check the destination that the response will send.

The Express HTML response check tracks the selected response content type.
String arguments to `send` use the default HTML type when no type is set.
Raw `write` and `end` calls require evidence of an HTML content type.
The file response check follows request data into the selected filename or
`root` option. A fixed directory limits lexical traversal and can still
contain files that require authorization.

The Express filesystem check tracks route request values into the path
arguments of Node file reads, writes, opens, copies, renames and stream
creation. It resolves built-in module and method bindings, including
supported promise APIs. Exact approved-path checks apply to the value passed
to the operation. Path construction on its own and calls through opaque
helpers remain outside the verified scope.

The libxml Express check follows request data into XML parsing through a
registered route. It resolves the parser package and effective options.
The checks model the libxmljs 1.x option precedence and supported numeric
flags. The legacy parseXmlString API and libxmljs2 use the noent option.
Network restrictions alone do not establish that entity replacement is
disabled.

The Node VM libxml check parses known JavaScript string literals as source
and resolves the parser through the supplied VM context object. It covers
runInContext, runInNewContext and compileFunction with a proven parsing
context. Dynamic source and unresolved context extensions remain outside
the verified scope.

The Node VM source checks trace Express request fields and the first parameter
of a conventional Lambda-style handler export into the executable program
argument. They resolve the Node built-in module and distinguish the source
argument from sandbox data, compile parameters and VM options. The Lambda
check uses source-level export evidence. Deployment configuration and
cross-module re-exports are outside the verified scope.

The dynamic JavaScript checks connect Lambda event values and browser URL
values to resolved eval and Function calls. Browser checks also cover the
program argument of setTimeout and setInterval. A function callback may
receive separate data arguments. Function parses its parameter syntax
alongside the body, so both kinds of source text are checked.

The Playwright and Puppeteer checks follow local package bindings through
browser, context, page and frame acquisition. They check program arguments
reached by registered Express request data or conventional Lambda event
data. Playwright initialization checks the effective script content.
Script file selection, browser policy and cross-module receiver flows
require separate evidence.

The Java SQL checks resolve query-text arguments on JDBC, Spring JDBC,
JPA, Hibernate, JDO, and Vert.x. They distinguish constructed text from
a complete runtime query whose caller warrants review. Fixed fragments,
binding parameters, and non-SQL overloads preserve their separate roles.

Apache HttpClient 4 checks cover deprecation, explicit obsolete TLS versions,
and cleartext requests with a bound client, request, and destination.

Python checks use Requests import and response
bindings to identify timeout and JSON parsing opportunities. Python
collection checks relate a live iterator to changes on the same collection.

Django SQL checks follow registered or typed request data into proven
ORM `raw` SQL and `extra(where=...)` clauses. Bound parameters remain separate
from query text. The Django file-path check adds FileResponse evidence when
the selected path reaches the response stream, keeping the opening as
the primary location.

The dynamic SQL audit traces constructed text to bound Psycopg, pg8000,
aiopg, asyncpg, and SQLAlchemy query arguments. It also checks SQLAlchemy
text construction and uses one finding for a proven TextClause that then
flows into execute. SQLAlchemy bare-string execute is modeled for pinned
legacy 1.3 or 1.4 requirements. Bound values stay separate from SQL text.

OCaml checks parse changed `.ml` implementations and `.mli` interfaces
with their respective native grammars. They cover Boolean comparisons,
conditional branches, local bindings, and simple reference updates.
Malformed files report incomplete coverage.

ASP.NET Web.config checks report explicit debug, trace, and cookie SSL
settings within `system.web`. The findings identify the declaration and its
scope. Deployment transforms and inherited settings can change runtime
configuration.

Ruby dataflow follows the `event:` keyword of a handler named in an AWS
SAM template with a local `CodeUri`. It resolves top-level methods and
class or module methods declared with `def self.name`. Changes to the
template can trigger findings in an unchanged handler. The unsafe
deserialization rule checks the first argument of `Marshal.load`,
`Marshal.restore`, and explicit `YAML.unsafe_load` or
`Psych.unsafe_load`. It follows local assignments, collection reads,
interpolated strings, and supported branches. Unsupported syntax on a
path to a matching sink can produce incomplete coverage.

Ruby collection tracking follows the selected field of a literal hash or
array through local aliases and branch joins. Computed keys can select
several fields. Collection mutations and opaque calls can limit coverage.
The Rails unsafe deserialization check follows controller `params`, unsigned
`cookies`, and `request.env` into Marshal, explicit unsafe YAML, and
`Oj.object_load`. It resolves these methods on directly declared Rails
controllers and conventional `ApplicationController` subclasses under
`app/controllers/`. Local variables, method parameters, and controller
methods that shadow the framework accessors affect source resolution.

Rails path checks follow request data into `send_file`, selected Ruby
filesystem calls, and Rails file or view selectors. The positional
checks distinguish paths from display filenames and file contents. The
render check recognizes positional view names and literal `file`,
`template`, `action`, and `partial` options. It can read both keyword
syntax and explicit option hash literals. Options assembled in a
variable and passed to `render` can limit coverage.

Python checks run on changed `.py` and `.pyi` files. Built-in ast-grep
patterns cover discarded equality comparisons in tests and invalid
`__init__` methods. Built-in syntax checks also cover control flow that
exits `finally`, invalid or unreachable code around `return`, suspicious
identity comparisons, and ungrouped string concatenation in list and set
literals. Custom Python packs support `kind: pattern` and `kind: taint`.

Python taint checks follow call results within function bodies in `.py`
files. The Flask dynamic-code rule follows request accessors, member reads,
and named string parameters from literal Flask or Blueprint route decorators
into the code argument of `eval` and `exec`. The Lambda rule follows
the event parameter of a Python handler declared in an AWS SAM template with
a local `CodeUri`. For unchanged templates, discovery covers `template.yaml`,
`template.yml`, `template.json`, `sam.yaml` and `sam.yml`.

Python taint checks follow assignments, projections, string building and
branches within each function. If a function contains a matching sink and
uses unsupported syntax, the report records incomplete coverage for it.
The Flask shell rule checks the command in `os.system`. The Lambda shell
rule also checks `os.popen`, recognized asyncio shell APIs, and selected
subprocess APIs with an explicit `shell=True`. Separate Lambda checks cover
executable selection. Flask and Lambda checks cover pickle, dill, jsonpickle
and explicit PyYAML unsafe loaders. A Lambda SQL check follows event values
into query text on resolved MySQL, PostgreSQL, SQL Server and SQLAlchemy
database APIs. Separately bound values stay out of the query-text check.
The Lambda DynamoDB check follows event data into the structure of legacy
filters and current condition expressions on resolved clients and tables.
It recognizes fixed filters that bind comparison values separately.
The Lambda HTML response check follows event data into the body of a
returned proxy response with an HTML content type. It recognizes
`html.escape` in plain HTML text and retains checks for scripts and URLs.
Python taint retains findings from supported paths even when later syntax
makes coverage incomplete.

Python call checks follow explicit absolute imports and aliases in
`.py` files. They cover blocking `time.sleep` in async bodies, discarded
`subprocess.call` statuses, unsafe temporary-name creation, interactive
debugger and exit calls. Ambiguous bindings are skipped.
Boto3 checks report credential-shaped literals in resolved client, resource,
and session parameters with the reported values redacted.
Python cryptography checks compare literal key sizes at resolved Cryptography
and PyCryptodome APIs. RSA uses 2048 bits for Cryptography and PyCryptodome's
documented recommendation of 3072 bits for its API. The rules also check DSA
below 2048 bits and selected small elliptic curves.
The Python hash check recognizes MD2, MD4, MD5 and SHA-1 selections on
supported APIs. It accepts explicit `usedforsecurity=False` on hashlib.
Cipher checks follow a resolved cipher constructor to `encryptor()` in
Cryptography or `encrypt()` in PyCryptodome. They report legacy algorithms
and ECB on those paths, including a proven preceding assignment.
PyJWT checks read explicit signature-verification options, unsigned encoding
options, literal signing keys, and password claims. They resolve stable
aliases and redact the selected JWT arguments in findings.

Python template rules check the compiled source in Flask and Jinja and
the format string in Django HTML helpers. They follow dynamic string
construction through assignments and accept fixed source or format strings
with separate context or substitution values.
Django taint checks use request annotations or statically resolved URL
patterns to identify request inputs. They cover dynamic code, shell
commands, file paths, SQL text, HTML response bodies, and outbound URLs.
The outbound origin rule checks the destination passed to Requests and
urllib, including a bound urllib Request passed to urlopen. A separate
warning identifies request input that inserts raw path text after a fixed
HTTP origin. Query, header, and body inputs are outside the path warning.
Encoding a path segment does not authorize access to downstream routes.
The Django URL checks compare literal routes in a module's `urlpatterns`.
They report repeated paths, conflicting views, and names shared by routes to
different views that accept the same supported reverse lookup arguments.
Findings include both registrations.
Flask route checks compare endpoint names within a resolved app or Blueprint.
Different callables sharing an endpoint report. Multiple paths may register
the same callable. Flask responses check returned JSON text that would use
the default HTML media type, request data that reaches an HTML body, and
request values that select a file or the serving directory. The file check
allows a request-selected filename passed to send_from_directory with a
trusted base. The HTML check respects statically visible media types and
escapes that protect the selected body.

The Flask outbound URL check follows request values into the origin of
resolved Requests calls. Fixed authority with request data confined to
path, query, headers, or body is allowed. The MethodView check detects
reachable session writes in registered GET handlers.

The Flask and Django redirect rules follow request values into the
`Location` of a redirect response returned by a handler. They accept
fixed origins and fixed relative prefixes that keep request data out of
the origin. The Django rule also recognizes a host-and-scheme check on the
same destination when only the checked value continues and the allowed hosts
are fixed. A hostname supplied by the request requires separate evidence
of trust.

The Flask generated-redirect rule follows an external `url_for` value
into a returned redirect. It resolves ordinary endpoints on the app
serving the handler and checks whether local startup configuration fixes
the generated hostname and port. A fixed origin also requires an explicit
HTTP or HTTPS scheme. Flask's trusted-host setting validates hostnames and
can leave the link's port request-dependent.

The Flask-Mail rule checks the origin of HTTP and HTTPS links in the plain
text or HTML passed to a same-app `Mail.send` or `Mail.send_message`.
It recognizes `Mail(app)` and a matching startup `Mail.init_app(app)`.
For a sent `Message`, it follows local aliases and the last verified
write to each content field. The origin check accepts request data
confined to the path, query, or surrounding message text.

Flask settings checks follow applications and responses constructed through
resolved Flask imports. They flag import-time development server calls,
explicit debug enablement, literal signing keys, and settings that disable
Flask-WTF CSRF protection. The signing key and nearby evidence are redacted.
The cookie check looks at session-like names and cookies with explicitly
configured security flags. The Flask-CORS check evaluates credential and origin
options on the same policy, including resource and app-level overrides when
they are statically visible. Runtime-loaded configuration can leave a policy
unresolved. These checks use the standard rule filters.

Pyramid checks cover missing or disabled Secure and HttpOnly flags on
authentication-ticket cookies, including the `http_only` constructor option.
The Pyramid HTML response rule supports request annotations and resolved
`view_config` functions. It follows client-controlled fields to Response
constructors and supported writes to the request's response body.
The rule recognizes explicit plain-text and JSON media types and supported
HTML text escaping.

Use `artifactChecks.pyramidCsrf` to require selected CSRF protections in
Pyramid source paths. The policy reports an explicit false value for
`require_csrf` on Pyramid views or in global defaults, or for `check_origin`
in global defaults. The checks are selected independently.

```yaml
artifactChecks:
  pyramidCsrf:
    - paths: ["src/**/*.py"]
      checks: [viewRequireCsrf, defaultRequireCsrf, defaultCheckOrigin]
```

Python transport checks cover explicit verification disablement in Requests,
urllib3, and selected standard-library TLS configurations. They also flag
remote literal HTTP URLs at resolved Requests entry points and HTTP or FTP
URLs at resolved urllib entry points. They also check plaintext urllib3 pools
with known remote hosts and ftplib client construction. The endpoint rule
accepts loopback hosts.
Python also checks Paramiko policies that accept unknown host keys, started
logging configuration listeners without an effective verifier, and explicit
obsolete TLS versions on resolved standard-library and pyOpenSSL contexts.
The password default rule reports nonempty string or bytes literals at
parameters named `password`, with the values redacted.

The executor check flags directly discarded `Executor.map` iterators when
it can trace the receiver to a standard-library executor constructor.
The cache check follows `functools.cache` and `functools.lru_cache` when
the decorator directly wraps a generator or coroutine function.

Python file checks flag writes through proven read-only handles, including
the default mode and simple local aliases. They also report two openings
assigned to the same local in one block when the first handle has no
observed close or escape. A separate check reports a function-local
handle from builtin open, io.open, or pathlib.Path.open that reaches
the end of the function or a direct return or raise without an observed
close or transfer of ownership. It skips functions with possible nested
captures or indirect access to locals and defers branch-dependent cleanup.
The named temporary file check links an explicit write to the next
statement's read through a separate handle opened with the same temporary
file's name.
The socket check reports a terminal `try` where an ignored shutdown
error skips closing the same local socket.

The mutable-default check follows list, dictionary, and set defaults
through simple local aliases and reassignments. It reports mutation sites
where the original default can be established, including calls to mutating
methods, indexed writes, and in-place operators.

`python-jinja-autoescape-disabled` reports Jinja constructors whose initial
HTML autoescaping is omitted or statically disabled. It resolves imports,
positional and named settings, and stable local aliases. Calls with unpacked
options or dynamic escaping policies are skipped. Review the finding in the
context of the output format when the constructor renders plain text.

Java condition checks report direct Boolean literal assignments used as
conditions and fixed `if` outcomes. Fixed outcomes can come from literal
logic or primitive Boolean locals with a known value in the same block.

React framework checks resolve `findDOMNode` to `react-dom` and legacy
lifecycles to a class that directly extends React's `Component` or
`PureComponent`. The styled-components rule requires an imported factory,
a render-local declaration, and use of the same binding in returned JSX.
The React state snapshot advisory checks a `const` state pair from React's
`useState`. It reports an unchanged primitive value passed to its private
setter in a synchronous inline JSX event handler. The analyzer requires
direct writes that preserve primitive state and checks for earlier setter
calls in the same handler.

The transport checks report literal remote HTTP URLs passed to global
`fetch` or a bound Axios client. They leave local and unresolved URLs outside
the check. The Node TLS check reports explicitly configured TLS 1.0 and
1.1 server minimums. The current runtime default and unresolved protocol
controls stay outside that check.

The browser messaging check reports explicit wildcard origins in
`postMessage` calls to proven parent, top, opener, or popup windows. It
covers the target-origin string and options-object forms.

The React Markdown check tracks browser URL input into a Markdown component
that enables raw HTML parsing with `rehype-raw`. It covers a direct plugin
list and a single JSX child or `children` property. Custom filters, spread
properties, and other plugin configurations stay outside this check.

JavaScript and TypeScript syntax checks report debugger statements,
conditional expressions with identical branches, and simple assignments
or initialized declarations that write to a binding named `undefined`. The
conditional check keeps condition effects and exceptions in its
guidance.
The local assignment check reports one literal write immediately
overwritten by another literal write to the same function-local variable.
The Node zlib check uses the documented 30,000-job example as its
threshold. It reports a counted loop that directly queues one proven
callback-style zlib call per iteration.

Terraform checks read changed `.tf` and `.tf.json` files. Correctness checks
report literal ZIP fields on image-packaged Lambda functions and reserved
names in literal Lambda environment maps. Security checks report optional
IMDS tokens in EC2 instances and launch templates, TLS 1.0 policies on API Gateway REST
custom domains, legacy CloudFront viewer policies, and explicit encryption
opt-outs for CodeBuild S3 artifacts and regional EBS defaults. The Athena
check reports an explicit waiver of workgroup settings where the workgroup
selects KMS encryption for S3 query results and declares no separate
encryption floor. EC2 resources can inherit their metadata settings
from the account or AMI. Settings that require variable or module evaluation
remain unresolved. Unparseable Terraform files appear in review coverage,
and `--require-complete` treats them as incomplete.

Terraform also checks server-side encryption for Kinesis Data Streams,
including the AWS provider default of NONE. The OpenSearch and Elasticsearch
checks cover legacy endpoint TLS policies and disabled node-to-node encryption.
They also check omitted node encryption on a cluster with a declared
multi-node configuration. Amazon WorkSpaces checks root and user volume
encryption independently. IAM wildcard checks include Identity Center
permission set inline policies.

Terraform flags explicit HTTPS
opt-outs on Azure Storage accounts and explicit policies that admit
unencrypted direct Cloud SQL connections. The latter recognizes both
`ssl_mode` and the legacy `require_ssl` setting.

Azure checks distinguish anonymous blob access from network access. They
inspect account and container permissions, inline and standalone firewall
defaults, and File Sync ingress policy. Direct storage account references in
the same Terraform module let the checks honor a blocking account setting.
A change to that setting can surface a finding on an unchanged child
resource. Module outputs and computed account references require separate
evidence of effective access.

The Key Vault check reports an enabled or default public endpoint with an
omitted firewall or an explicit Allow ACL fallback. The IoT Hub check
requires explicit public access and either an omitted network rule set or
an explicit Allow fallback. Declared Deny fallbacks and unresolved rule-set
expressions stay quiet. These checks describe network configuration on
selected resources. Authentication is governed separately.

Key Vault also checks for explicitly disabled or omitted purge protection.
Soft-delete still gives authorized operators a recovery window. Purge
protection prevents permanent deletion during that window, and Azure
prevents turning it off after activation. Computed values remain unresolved.

The Azure App Service and Function App checks cover HTTPS-only mode,
explicit TLS 1.0 or 1.1 on the app and SCM endpoints, remote debugging,
and explicit plaintext FTP publishing. Current and supported legacy
resource declarations use their own TLS field names. Disabling either
required publishing credential keeps the FTP declaration quiet. The checks
cover supported deployment slots and leave computed values unresolved.

Azure WAF policy checks flag explicit disablement on Application Gateway,
Front Door Classic, and Front Door Standard or Premium policy declarations.
Detection mode and policy associations are separate settings.

The AKS check covers public control planes with omitted, empty, or
unrestricted IPv4 allowlists. It recognizes both AzureRM allowlist fields,
private clusters, and the special Azure load-balancer restriction.
Azure custom role checks report management-plane wildcards without action
exclusions. Linux scale set checks report explicit password authentication.

Cosmos DB checks report an enabled public endpoint when IP and VNet
filtering are absent or when the declared IP range covers all IPv4
addresses. The standalone 0.0.0.0 entry is an Azure datacenter exception.
The metadata check separately requires account-key authentication and
metadata writes to be enabled or at their enabled defaults. Redis checks
explicit non-SSL ports and plaintext client protocol settings.

Cloud SQL also checks for unrestricted public IPv4 in authorized networks.
It resolves dynamic blocks with literal collections and records incomplete
coverage when a potentially unrestricted block has an unresolved expansion
or public-IP flag. Cloud Storage checks public principals declared in bucket
IAM member and binding resources. Organization and bucket public access
prevention can override those grants.

The same IAM principal check covers Artifact Registry repositories,
BigQuery tables, Dataproc clusters, and Pub/Sub topics. IAM scope checks
report broad basic roles at the folder or organization and project-wide
Service Account User and Token Creator grants. Findings describe the
configured scope and cite declared IAM conditions.

The Google Cloud VPC firewall check covers declared IPv4 and IPv6 world
sources reaching FTP, SSH, MySQL, or Remote Desktop ports. It handles port
ranges, literal dynamic blocks, and ignores disabled and egress rules.
The GKE check distinguishes direct IP access from DNS access, private-only
endpoints, and explicit authorized networks. It reports unrestricted CIDRs
and checks for an omitted allowlist when the cluster explicitly enables IP
access. Other endpoint defaults depend on the GKE version and configuration.

GKE hardening checks cover explicit legacy ABAC and client certificate
issuance, Shielded Nodes opt-outs, Compute Engine metadata exposed to pods,
and explicit disablement of legacy network policy. Dataplane V2 and
Autopilot manage network policy enforcement independently. Integrity
monitoring checks cover explicit opt-outs on inline and separate node pools,
Compute instances, and instance templates.
Compute Engine instance metadata checks report explicit OS Login disablement
and interactive serial console enablement. They read literal instance settings
and leave inherited project settings and organization policy to deployment
verification.

Cloud DNS checks cover public managed zones and report explicit DNSSEC
disablement and RSA/SHA-1 signing settings. Omitted DNSSEC configuration
can preserve existing zone state. Transfer mode keeps DNSSEC enabled.

For Memorystore for Redis instances, the authentication and client TLS
checks use the documented disabled defaults. Explicit disabled values also
match in HCL and Terraform JSON. Computed settings stay outside these checks.

AWS checks also flag EKS public endpoints with unrestricted CIDRs, including
the documented defaults for a declared `vpc_config` block. Literal private
settings and restricted public CIDRs are accepted. OpenSearch and Elasticsearch
checks report explicit at-rest encryption opt-outs. RDS checks flag explicit
public endpoint settings and source literals in master password arguments,
including write-only fields. Static report excerpts and patches that overlap
RDS password arguments are omitted.
The Application Load Balancer check reports disabled or omitted invalid
HTTP header filtering. The Redshift check reports explicit false
`require_ssl` values and the documented legacy `redshift-1.0` default
when the group omits the parameter. The SNS check reports a missing or
empty topic KMS setting.

The DocumentDB audit export check requires a declared CloudWatch audit
export. Event generation depends on the cluster parameter group. The SQS
check reports explicit SSE-SQS disablement when KMS is unset. Amazon SQS
enables SSE-SQS on newly created queues by default.

The RDS backup check reports a literal zero retention period on a DB
instance. The Cloud SQL check reports a literal MySQL `local_infile`
flag set to `on` in an instance's database settings.

IAM checks inspect Allow statements in Terraform IAM policy documents and
identity policy resources. They recognize literal policy JSON and HCL
`jsonencode` objects, and report the action and resource wildcards from the
same statement. They describe the declaration. Policy attachments, overrides,
permission boundaries, and organization policy determine effective access.

Template security checks recognize EJS, Mustache, Rails HTML ERB, and Vue HTML
templates. They flag dynamic unescaped output, output inside executable inline
scripts, and dynamic Vue `v-html`. The ERB checks recognize Rails escaping
helpers and inspect their placement in JavaScript. Trust, application-specific
helpers, and sanitizer behavior still require review. External Vue templates
and unsupported Vue template languages appear as incomplete coverage.

## Enable a shared pack

Register a local directory or a Git repository in
[`.autoreview/rulepacks.yaml`](autoreview-directory-layout.md#rulepacksyaml).
The directory must contain `rulepack.yaml` with the same ID as the registration.
Local paths are relative to the reviewed repository root. A Git source can
specify a commit or tag with `ref` and a directory with `subpath`.

```yaml
packs:
  - id: team-go
    source:
      kind: git
      url: https://github.com/example/team-rules.git
      ref: v1.2.0
      subpath: packs/team-go
    trust: shadow
```

Use `autoreview rules packs` to see the registered sources and resolved rule
counts. Set `trust: full` to surface findings. A shadow pack still runs and
records its findings under suppressed results. Remove the entry to stop
loading the pack.

## Change one rule

| What to change | Where to change it |
| --- | --- |
| Severity, message, matching constraints, or file globs for a pattern rule | Edit the rule's YAML in a pack you control. Pattern rules support ast-grep's `files` and `ignores` globs and `severity: off`. |
| A rule from a shared Git pack | Copy the pack locally, edit the rule, and point the existing registration at the local copy. Use one active definition per rule ID. |
| A built-in pattern rule | Edit its catalog definition and rebuild AutoReview. Project registration currently accepts pack sources and trust settings. It has no per-rule override for built-ins. |
| A supported complexity limit | Add a `kind: threshold` rule in a local pack. The engine selects the override by `metric`. Threshold selection is shared by the analyzer across the languages it supports for that metric. |

For example, this rule lowers the cyclomatic-complexity limit from 10 to 8.
A function with complexity 9 now produces a finding. The analyzer continues
to supply its severity and message. If you filter the review by aspect,
include `design` to run the complexity analyzer.

```yaml
id: team-cyclomatic-complexity
language: Go
kind: threshold
category: correctness
severity: warning
metric: cyclomatic-complexity
threshold: 8
message: High cyclomatic complexity
```

Put this file in a local pack with a `rulepack.yaml` manifest and register the
pack with full trust when applying the new limit. Run
`autoreview rules packs validate PATH_TO_PACK`, then use a static review on a
known match and a similar valid change to check your settings.

## Configure checks for project files

Some built-in checks apply to workflows, migrations, or schemas based on
`artifactChecks` in `.autoreview/config.yaml`. The rule's **Enabled by** line
shows the corresponding setting. For example, enable immutable GitHub
Actions references with a boolean, and tell the PostgreSQL check which
migrations your runner wraps in a transaction with path globs.

```yaml
artifactChecks:
  immutableGithubActionRefs: true
  transactionalPostgresMigrations:
    - "db/migrations/**/*.sql"
```

Run a static review on a change to a workflow or a matched migration to
verify the configuration. Other artifact settings take these values.

| Setting under `artifactChecks` | Value |
| --- | --- |
| `immutableGithubActionRefs` | Set to `true` to require a full commit SHA for repository actions and reusable workflows, and a digest for Docker images used in workflow steps. |
| `githubActionsScriptInputs` | Check GitHub Actions expressions directly substituted into `run` or `actions/github-script` code. Tracks selected event fields and input values, including aliases in workflow, job, and step environment mappings. |
| `githubActionsLeastPrivilege` | Check for effective `write-all` permissions in workflow jobs. |
| `githubActionsWorkflowContracts` | Set to `true` to use actionlint from `PATH` on changed workflows and their local callers. Reports missing required inputs, wrong input types, and invalid output references. Shell and Python linters are disabled. |
| `goTlsMinimumVersion` | Set to `"1.2"` or `"1.3"` to require an explicit `MinVersion` at least that high in Go `crypto/tls.Config` literals. Omit the setting to leave this policy disabled. |
| `goPrivatePathPermissions` | A list of scopes with repository-relative source globs in `paths` and POSIX runtime path globs in `destinations`. In scope, bound Go file operations with statically known destinations and modes report requested group or other permission bits. `OpenFile` must include `O_CREATE`. |
| `goExplicitListenerBindPaths` | Repository-relative Go source globs for services that must bind to a specific interface. Detects confirmed wildcard TCP addresses in direct `net.Listen` and `tls.Listen` calls. |
| `goListenerTlsPaths` | Repository-relative Go source globs for services that must terminate TLS in the application. Detects direct `http.ListenAndServe` and provable plaintext gRPC serving on non-loopback TCP listeners. Select files that require application-side TLS. |
| `digestMinimum256Paths` | Repository-relative source globs for protocol or compliance code that requires a digest output of at least 256 bits. Reports recognized 224-bit digest selections in Go, Java, PHP, Python, and Ruby. Keep checksum-only files outside this scope. |
| `awsCdkBucketExplicitEncryptionPaths` | Repository-relative JavaScript and TypeScript source globs requiring a stock S3 bucket construct to set an encryption mode or supply a KMS key. |
| `awsCdkCodebuildNoBadgePaths` | Repository-relative JavaScript and TypeScript source globs disallowing an enabled build badge on stock CodeBuild projects. |
| `browserNoNativeDialogPaths` | Repository-relative JavaScript and TypeScript source globs for surfaces that use application-provided dialogs. Reports resolved browser `alert`, `confirm`, and `prompt` calls. |
| `jsxNoPropSpreadPaths` | Repository-relative JSX and TSX source globs for surfaces that require explicit props. Reports spread attributes on opening or self-closing tags. |
| `htmlIndexablePaths` | Repository-relative HTML source globs for pages that should be indexed. Reports literal `noindex` or `none` directives in a robots meta tag in the document head. |
| `htmlSubresourceIntegrity` | HTML integrity scopes with `paths` and optional exact `exemptHosts`. Reports missing or empty integrity metadata on remote scripts and stylesheets. |
| `apexNoGlobalPaths` | Repository-relative Apex globs for package source that excludes global API visibility. Reports declared `global` modifiers outside test source. |
| `apexExplicitSharingPaths` | Repository-relative Apex globs for classes that need an explicit sharing mode. Known Salesforce exception subclasses and test source stay quiet. |
| `apexNamedCredentials` | Apex scopes with `paths` and exact `hosts` that require a Named Credential. Reports explicit authorization headers on resolved callouts to those hosts. |
| `visualforceCspPaths` | Repository-relative Visualforce `.page` globs for pages that require a CSP header. Pairs each page with its metadata, checks for API version 55.0 or newer, then checks the root page attribute. |
| `pythonPrivatePathPermissions` | A list of scopes with source globs in `paths` and absolute POSIX runtime path globs in `destinations`. In scope, bound `os.chmod` and `pathlib.Path.chmod` calls with known modes report requested group or other permission bits. |
| `laravelSessionCookies` | A list of scopes with `paths` for Laravel `config/session.php` files. Select `requireSecure`, `hostOnly`, `requireSameSiteLaxOrStrict`, or a positive `maxPersistentCookieMinutes`. Policies use effective literal settings in the selected file. A browser-session cookie has a separate server-side lifetime. |
| `dockerfileImageDigests` | Set to `true` to require a digest on literal external Dockerfile base images. The default policy reports omitted tags and explicit `latest` tags when the reference has no digest. |
| `dockerfilePackageUpgrades` | List Dockerfile path scopes that enforce a package upgrade policy. Set `includeTargeted: true` in a scope to include package-specific updates. |
| `dockerfileAptRetainedArchives` | List Dockerfile path globs for builds where APT retains downloaded package archives in its default location. |
| `terraformS3VersioningRequired` | Set to `true` when the repository requires S3 object versioning for recovery. Reports explicit inline disablement and `Suspended` or `Disabled` declarations linked to a bucket in the same Terraform module. Buckets whose versioning setting is omitted, dynamic, or managed outside the module remain unresolved. |
| `djangoRestFrameworkDefaultThrottling` | Set to `true` when the project requires default throttling in its Django REST framework settings. Checks final literal `REST_FRAMEWORK` declarations for default classes and matching rates for built-in user and anonymous scopes. |
| `djangoResponseCookies` | Select deployment paths and exact cookie names for `secure`, `httpOnly`, and `sameSite` checks on bound Django responses. |
| `djangoCsrfExemptSessionPosts` | List path globs for active URLConf modules that use Django session authentication in the deployment. The policy checks proved local login-required POST routes that write to the session and explicitly exempt CSRF. |
| `openAiChatCompletionBudget` | Set to `true` to require an output budget on resolved OpenAI Chat Completions calls in JavaScript, TypeScript, and Python. The check accepts `max_completion_tokens` and legacy `max_tokens`. |
| `aiSdkAttribution` | Select source path globs and required attribution checks. Supported checks are `openAiResponsesSafetyIdentifier` and `anthropicMessagesUserId`. |
| `aiSafetySettingScopes` | A list of SDK safety policy scopes with repository-relative `paths`, a `provider` of `cohere`, `gemini`, or `mistral`, and exact `models` known to support the requested setting. In scope, report omitted settings on resolved SDK calls. |
| `claudeProviderEndpoints` | List Claude settings scopes with repository-relative `paths` and exact `allowedEndpoints`. Reports an effective provider URL override under `env` outside the matching allowlist. |
| `ideRelativeExecutables` | List VS Code settings scopes with repository-relative `paths` and optional exact `approvedPaths`. Reports unapproved workspace-relative values in recognized toolchain settings. |
| `aiSystemInstructionPaths` | Select source path globs for roles that require a nonempty instruction in stock Anthropic Messages, Gemini generation, or OpenAI Chat Completions requests. |
| `javaServletSessionCookieNames` | List exact, case-sensitive names for manually issued servlet session cookies. AutoReview checks their `HttpOnly` and `Secure` flags at `addCookie`. Cookies whose value is directly established as a servlet session ID are checked without this setting. |
| `gitleaks` | Set to `true` to scan changed regular files with a Gitleaks executable on `PATH` outside the reviewed repository. The local scan uses the executable's built-in signatures and passes only detector IDs and locations back to AutoReview. |
| `semgrepConfig` | Path to a local Semgrep Community Edition rule file with unique IDs. AutoReview checks reporting fields on unversioned search and taint rules before invoking `semgrep` on `PATH`. |
| `localeCatalogs` | List entries with a `reference` locale file and its `translations` file paths. |
| `reactNextApplications` | List Next.js application directories for merge-base comparison of client imports reaching explicit `server-only` markers. See [React review checks](react-review.md). |
| `npmPackageCompleteness` | List `package.json` globs of npm packages to check for omitted entry-point dependencies. |
| `dependencyReleaseAge` | Set positive whole-day floors using `bunMinimumDays`, `poetryMinimumDays`, `pnpmMinimumDays`, or `yarnMinimumDays`. The policies check explicit settings in supported, versioned project configurations. |
| `npmExactDependencyVersions` | List manifest scopes with repository-relative `paths` and selected `groups` of `dependencies`, `devDependencies`, `optionalDependencies`, or `peerDependencies`. In those blocks, require exact versions for registry packages and registry aliases. |
| `postgresRequiredColumns` | Provide a tracked `schema` SQL file and `migrations` globs. The merge-base schema establishes which tables existed before the changed migrations. Use schema-qualified table names and migrations ordered by repository path. |
| `protobufCompatibility` | List the path globs of schemas to compare across the review base and head. |
| `openApiCompatibility` | List tracked root OpenAPI document globs, such as `apis/*/openapi.yaml`. AutoReview compares the merge base and head with oasdiff, including changes in local files referenced by an unchanged root document. |
| `outboxOperations` | List entries identifying `paths`, the imported `databaseWrite` operation, and the imported `brokerPublish` operation. |
| `expressRoutePolicies` | List entries selecting `paths`, an HTTP `method`, and a `route`. Each entry can define `authorization`, `workload`, or `sharedResource` checks. |

Use the [artifact settings schema](../crates/schema/src/artifact_config.rs)
for the nested fields. Spring Boot cookie checks are enabled by the detected
`application*.properties` path. Use the rule description to check which
setting or file detection applies.

Spring Boot Actuator exposure is checked in `application*.properties`,
`application*.yaml` and `application*.yml` under `src/main/resources` or its
`config` directory. The check reports a web exposure wildcard or explicitly
included sensitive endpoints. Exclusions and access settings in the same
configuration document apply. Profile selection, configuration supplied at
runtime, listener reachability and application authentication require separate
deployment evidence.

The Go TLS minimum policy checks the value written in the configuration
literal. An omitted field or explicit zero leaves the minimum to Go and
triggers the opt-in rule. Values calculated at runtime are unresolved.

Use `symfonyCsrfConfigPaths` to select active browser application configuration
and `symfonyPrivateCorsPaths` to select PHP files whose returned responses
require restricted origins.

```yaml
artifactChecks:
  symfonyCsrfConfigPaths: ["app/config/packages/prod/framework.php"]
  symfonyPrivateCorsPaths: ["app/src/PrivateResponse.php"]
```

The checks require matching Composer dependencies and resolved stock Symfony
classes. The CSRF check reads the selected configuration's effective literal
framework options. The CORS check follows direct responses and simple local
header writes, including later replacements.

Use `artifactChecks.expressSessionCookies` to enforce session cookie
configuration in selected Express middleware source files.

```yaml
artifactChecks:
  expressSessionCookies:
    - paths: ["apps/accounts/src/session.ts"]
      expectedName: "accounts.sid"
      expectedPath: "/accounts"
      maxAgeMilliseconds: 3600000
```

Each field after `paths` is optional. The check follows bounded literal or
local options passed to stock `express-session` or `cookie-session`. Select
the source scope that corresponds to the relevant deployment. Cookie expiry
and server-side session retention are separate settings.

Use `artifactChecks.expressMiddlewarePolicies` to select Express application
and router files with directory-listing or JWT revocation requirements.

```yaml
artifactChecks:
  expressMiddlewarePolicies:
    - paths: ["apps/accounts/src/routes.ts"]
      approvedDirectoryListings:
        - mount: "/help"
          directory: "public/help"
      jwtRevocationMounts: ["/accounts", "/billing"]
```

List approved `serve-index` pairs by their local mount and directory strings.
An empty list prohibits all resolved listings in the selected files. Omit
the list to leave directory listings unchecked. Approvals and revocation
requirements are combined across matching scopes. Use `/` for a standalone
`app.use(middleware)` registration. Router mounts are matched as written in
the selected file.

On selected mounts, AutoReview reports a missing or explicitly null
`isRevoked` option on recognized `express-jwt` middleware registrations.
The check covers literal options and bounded local declarations.

Use `artifactChecks.argon2idRequiredPaths` to select JavaScript or
TypeScript files where password hashing requires Argon2id. AutoReview
reports explicit Argon2i or Argon2d selections on proven `argon2.hash`
calls. It leaves the package default, unresolved options and work-factor
configuration to separate checks.

Use `artifactChecks.sequelizeExplicitPostgresTlsPaths` to select Sequelize
v6 source files or CLI configuration profiles that require explicit TLS for
remote PostgreSQL connections. AutoReview checks literal non-loopback hosts
and reports absent or false `dialectOptions.ssl` in recognized configurations.
The policy requires explicit configuration even when the deployment can set
`PGSSLMODE`. It leaves connection URLs, replication, dynamic options and
runtime certificate validation outside the check.

Use `artifactChecks.nodeGcmExplicitTagLengthPaths` to select Node.js
AES-GCM decryption source files where the cipher must declare its
authentication tag length. AutoReview checks recognized
`crypto.createDecipheriv` calls that omit the options argument and whose
result receives an authentication tag. The policy requires the constructor
setting even when a caller checks the length. Options supplied as a fourth
argument and the validity of the configured length require separate analysis.

Use `artifactChecks.pythonAuthenticatedEncryptionPaths` for Python modules
whose standalone ciphertext return values require built-in authentication.
AutoReview checks PyCryptodome AES classic modes and supported
`cryptography` encryptor calls. Wrapped returns, explicit authentication in
the same function, and unresolved mode or receiver provenance remain quiet.

Use `artifactChecks.pythonTlsCipherSuites` to configure approved OpenSSL
cipher-suite names for selected Python files.

```yaml
artifactChecks:
  pythonAuthenticatedEncryptionPaths: ["app/crypto/*.py"]
  pythonTlsCipherSuites:
    - paths: ["app/client/tls.py"]
      allowedSuites: ["ECDHE-ECDSA-AES128-GCM-SHA256"]
```

The TLS policy compares explicit colon-separated suites on bound
`SSLContext.set_ciphers` calls. Every matching scope applies. OpenSSL group
expressions, multiple observed settings on one context, and protocol
negotiation require separate evidence.

Use `artifactChecks.androidPinExpirationPaths` to select Android Network
Security Config paths where every valid pin set requires a rotation deadline.
The Android check follows the main manifest's local XML resource on projects
with a proven minimum API of 24 and no competing resource. Findings point to
pin sets that omit the expiration declaration. Android stops enforcing pins
after the declared date.

Use `artifactChecks.hugoPublicProductionSites` to select Hugo project
directories relative to the repository, using `.` for the repository root.
Select public builds that use the conventional production configuration and
have no base URL override at invocation. AutoReview checks
the effective site-wide `baseURL` from the root, `config/_default` and
`config/production` declarations and reports loopback hosts.

Use `artifactChecks.scalaCompileDiagnosticsPaths` to select sbt files where
the direct Scala 2.13 compile scope must omit verbose compiler diagnostics.
The check follows literal option additions, removals and replacements.

### Check Dockerfiles

AutoReview checks literal external `FROM` references in changed Dockerfiles
and Containerfiles. It reports either an implicit or explicit `latest` tag by
default. Enable `artifactChecks.dockerfileImageDigests` to require a digest on
each literal external base image instead. That policy accepts lowercase
SHA-256, SHA-384, and SHA-512 digests of the expected length. Both policies
accept `scratch` and references to earlier build stages. References containing
build arguments remain unresolved. The check runs without Docker or a registry
connection.

The runtime-user check follows the final stage and its local ancestors. It
reports a literal root user or the root default from a scratch stage when it
can also see the runtime command. Settings inherited from an external image
and builds that select a different target stage require separate evidence.

Correctness checks report repeated `CMD`, `ENTRYPOINT`, and `HEALTHCHECK`
instructions within each build stage. They also report literal `EXPOSE` ports
above 65535, reversed literal port ranges, and deprecated `MAINTAINER`
instructions. Shell-form `CMD` and `ENTRYPOINT` get an advisory about signal
handling unless a `SHELL` instruction applies locally or through an earlier
stage. External images may also supply a shell through their image metadata.
A fixed `FROM --platform` value in a general-purpose stage gets an
advisory about building for other platforms. Variables and platform-specific
stage names are supported.

Installation checks report direct `apt-get`, `dnf`, `yum`, and `zypper`
commands in `RUN` when the parsed arguments leave confirmation implicit.
They cover JSON exec form and simple commands in the default POSIX shell.
Custom shells, wrappers, dynamic arguments, and package-manager configuration
files require separate evidence.
The APT advisories prefer the scripting interfaces in `apt-get` and `apt-cache`
and check whether a direct `apt-get install` selects a recommendation policy.
An explicit choice to install recommended packages satisfies that advisory.

The working-directory advisory locates a leading literal `cd` in a direct
shell-form `RUN`. That directory change is local to the instruction. Use
`WORKDIR` when sharing the directory with later instructions is intentional.

The pipeline check reports real pipes in direct shell-form `RUN` statements
when failures in earlier commands can be hidden. It tracks literal
`SHELL` options through local stage inheritance and checks whether a preceding
`set -o pipefail` covers the path to the pipeline. Use a shell that supports
`pipefail`, or check the commands separately. Scripts in compound blocks,
subshells, heredocs, and unknown shells require separate evidence.

The default-shell advisory reports a direct forced symbolic link from
`/bin/sh` to Bash or Zsh in a shell-form `RUN` before any applicable
`SHELL` instruction. Use `SHELL` when the interpreter change is intended only
for later Dockerfile instructions. A symlink also affects image scripts that
invoke `/bin/sh`.

The sudo advisory covers literal, direct command invocations in a default
POSIX stage. Select the build-step user with `USER` and restore the intended
runtime user after setup.

The remote ADD check flags literal HTTP or HTTPS file downloads that omit
`--checksum`. The check covers shell-form sources and keeps URLs out of the
finding text. Local archives and Git sources require separate evidence.

The pip cache check follows direct install commands with visible remote
requirements and a known cache directory. It accounts for explicit pip
options, literal environment settings, covering build mounts, and a final
`pip cache purge` connected by `&&` for the same cache. The extra-index
check reports when the install can search multiple package indexes. It
honors `--no-index` and keeps index URLs out of findings. Package contents,
pip configuration files, and environment settings inside external base images
require separate evidence.

The cache checks follow simple `&&` and `||` chains in the default shell. They
report APT package lists, DNF cache data, or APK repository indexes that can
remain on a successful `RUN` path. Cleanup must run after the final
cache-producing operation in that layer. A literal bind, cache, or tmpfs mount
covering the default cache path keeps that path out of the layer. APK's
`--no-cache` and `--cache=no` options prevent that invocation from leaving
indexes on the image filesystem. Configured cache directories and unsupported
shell commands require separate evidence.

Zypper download-only installs can leave package archives independently of
repository metadata. Basic `zypper clean` clears package archives and
`zypper clean --all` also clears metadata. Select Dockerfiles that retain APT
archives with `dockerfileAptRetainedArchives`. This check keeps APT package
lists separate from the archive directory that `apt-get clean` clears.

The security check flags
credential-like `ARG` and `ENV` names, such as `DB_PASSWORD` or `API_KEY`, and
omits their values from findings.

To enforce the build's package upgrade policy, select Dockerfiles by path.

```yaml
artifactChecks:
  dockerfilePackageUpgrades:
    - paths: ["images/prod/**/Dockerfile", "images/prod/**/*.Dockerfile"]
      includeTargeted: false
```

The check recognizes upgrades through APK, APT, DNF, YUM, and Zypper.
It reports global upgrades in matching files. With `includeTargeted: true`
it also reports upgrades for named packages. If scopes overlap, a matching
scope with `includeTargeted: true` includes both kinds of upgrade.

Use `autoreview rules describe dockerfile-package-upgrade-policy` to see the
activation setting. To verify activation, compare static reviews on two saved
heads with identical Dockerfiles and different policy settings. Run
`autoreview diff --base <base> --head <head> --expected-head <head> --static-only --report-json <report.json>`
and select findings whose `source.ruleId` matches the rule ID. Both heads should
contain the Dockerfile change relative to the base.
[Exact-ID fixture example](semgrep-audit/replay-dockerfile-package-upgrades.py)

### Check Docker Compose files

Security checks inspect changed `compose.yml`, `compose.yaml`,
`docker-compose.yml`, and `docker-compose.yaml` files, including variants
such as `compose.override.yaml`. A top-level `version` field is optional.
The checks report privileged services, explicit seccomp or SELinux
disablement, and service access to the host Docker API through a socket mount
or `use_api_socket`.

The socket check looks at the mount source in short and long syntax. An
anonymous volume at a socket-shaped container path does not expose the host
socket. A read-only bind can still give a service access to the Docker API.

The checks resolve YAML anchors and merges within each service declaration.
An explicit service setting takes precedence over inherited settings. Findings
cite the declaration and any relevant references within the file. The checks
run without Docker and inspect literal configuration in each changed file.
Environment interpolation and effective configuration across Compose files
require separate evidence.

Use these path lists to enforce a security policy for Compose services.

```yaml
artifactChecks:
  composeNoNewPrivileges: ["deploy/prod/**/compose*.yaml"]
  composeReadOnlyRootFilesystem: ["deploy/prod/**/compose*.yaml"]
```

On selected paths, the policies check the effective local settings for
services with an image or build declaration. They resolve YAML anchors
and local merge overrides. Review the effective configuration separately
for services using `extends` or external Compose overlays.

### Check Kubernetes manifests

Security checks recognize Kubernetes workload manifests, ClusterRoles,
APIServices, Secrets, and kubeconfig files in changed YAML and JSON. They
inspect multi-document YAML and Kubernetes List items. Workload checks
resolve pod templates, regular containers, init containers, and ephemeral
containers. Container seccomp settings take precedence over pod defaults.
Socket findings cite both the hostPath and the container mount.

The checks flag explicitly unsafe declarations. Helm templates and
Kustomize overlays require their rendered manifests. Wildcard ClusterRole
findings describe the declared grant. Secret findings cover literal values
under credential-like keys. Static report excerpts and suggested patches
that overlap Secret data are omitted.

Configure path lists to require non-root execution, explicit privilege
escalation prevention, or a read-only root filesystem.

```yaml
artifactChecks:
  kubernetesRunAsNonRoot: ["deploy/prod/**/*.yaml", "deploy/prod/**/*.yml"]
  kubernetesDisallowPrivilegeEscalation: ["deploy/prod/**/*.yaml", "deploy/prod/**/*.yml"]
  kubernetesReadOnlyRootFilesystem: ["deploy/prod/**/*.yaml", "deploy/prod/**/*.yml"]
```

The non-root check uses local container settings before pod defaults. It
also checks a conflicting explicit UID 0 on Linux or ContainerAdministrator
user on Windows when non-root enforcement is active. The other two policies
apply to Linux workloads. The escalation policy reports omitted
allowPrivilegeEscalation fields and the automatic check reports explicit
true. Privileged containers and containers with SYS_ADMIN are excluded from
the omission check because setting the flag alone cannot limit their access.
These checks cover regular, init, and ephemeral containers. Use separate
evidence for the image user, admission policies, and overlays.

Use `artifactChecks.kubernetesStaticCpuManager` to select regular containers
that need exclusive CPUs on Linux nodes using the static CPU Manager policy.

```yaml
artifactChecks:
  kubernetesStaticCpuManager:
    - paths: ["deploy/compute/**/*.yaml"]
      namespaces: ["compute"]
      kinds: ["Deployment", "Job"]
      containers: ["worker"]
```

The check verifies explicit equal CPU and memory requests and limits for
each regular and init container before reporting a fractional CPU request
for a selected container. Confirm the node policy and placement separately.

### Run local Semgrep rules

```yaml
artifactChecks:
  semgrepConfig: .autoreview/semgrep.yaml
```

The file can be relative to the repository or an absolute local path. It must
contain a Semgrep `rules` list. AutoReview reads it once per review and uses the
same rules for both revisions when comparing findings with `--new-findings`.
Semgrep Community Edition scans the changed files in the checked Git snapshot
with metrics and version checks disabled. Rule findings use IDs such as
`semgrep.my-rule` and retain Semgrep's rule metadata. Scanner errors and rule
skips appear in analysis coverage and can fail a review with `--require-complete`.

### Check npm package contents

```yaml
artifactChecks:
  npmPackageCompleteness:
    - "packages/*/package.json"
```

For each matching package touched by the diff, AutoReview uses npm's offline
pack list to check whether published JavaScript entry points load existing
relative files that the package omits. The rule checks static imports and
re-exports, as well as direct `require` calls in top-level declarations and
standalone statements. Use `--new-findings` to compare package contents with
the merge base when a packaging change leaves the import line untouched.

The rule requires npm on `PATH` and disables package scripts. It skips
private packages and packages with a `prepare`, `prepack`, or `prepublishOnly`
script because those scripts can change which files ship.

### Check OpenAPI compatibility

Add published root documents to `artifactChecks.openApiCompatibility`. Put
`oasdiff` on `PATH` and run `autoreview diff --base main --static-only`.
Relative references resolve inside each Git revision. A missing tool or a
reference outside the checked revision produces an analysis coverage issue.
File reference paths must use letters, digits, dots, underscores, hyphens,
and forward slashes. A schema that changes its reference base with `$id`
also produces a coverage issue.
oasdiff warnings that need a compatibility judgment appear as coverage issues.
Use `--require-complete` to make those issues fail the review.

### Check revision-bound ecosystem contracts

Supply `.autoreview/ecosystem-contracts.json` from a CI job that resolves the
effective facts for the review merge base and head. Set
`artifactChecks.ecosystemContractsEvidence` for a custom path. The available
facts and attribution format are documented in [Ecosystem contract evidence](ecosystem-contract-evidence.md).

## Inspect a rule that uses model confirmation

A rule marked `semantic: true` can send a deterministic finding to the
model verifier for a second look. Use a static-only review to inspect the
match and a normal review of the same revisions to inspect the verifier's
result. Confirmation requires a model backend and remaining review budget.
It runs in the standard and deep tiers.

To disable the finding verifier while still allowing model specialists to
review the diff, add this to `.autoreview/config.yaml`.

```yaml
verify:
  enabled: false
```

Use `--static-only` to skip both model stages for a run.
For project-specific specialist checks, edit
[`.autoreview/skills/<aspect>/instructions.md`](autoreview-directory-layout.md#skills).

The performance specialist runs in the standard and deep tiers when a change
touches paths that its `skill.yaml` names. Otherwise the correctness specialist also looks for wasted
CPU and memory, or the security or design one if that doesn't run. This needs
no extra model call. Your own `instructions.md` for that specialist doesn't replace this part.
Choosing specialists with `--aspects` leaves it out.

For detector syntax and fixtures, see the [rule authoring reference](../.agents/skills/authoring-rules/reference/rule-dsl.md).
For a worked example, see the [Go correctness fixes and replay](go-correctness-replay.md).

### Scope Terraform availability and recovery policies

Set repository-relative Terraform file globs for each policy in
`.autoreview/config.yaml`. An empty or omitted list leaves that policy off.
For example, you can require Multi-AZ and load balancer deletion protection
for production AWS resources and object versioning for production Google
Cloud Storage buckets.

```yaml
artifactChecks:
  terraformPolicies:
    awsRdsMultiAz: ["infra/prod/aws/**/*.tf"]
    awsLoadBalancerDeletionProtection: ["infra/prod/aws/**/*.tf"]
    gcpStorageVersioning: ["infra/prod/gcp/**/*.tf", "infra/prod/gcp/**/*.tf.json"]
```

The policies check matching primary Terraform files and recognize supported
resource types and literal settings. Missing settings and literal false
report when the provider default is disabled. Unresolved values do not
establish a violation. Invalid globs appear as incomplete coverage for the
affected rule. Use patterns that select the repositories and deployment
resources subject to the policy.

For a saved Git replay case, set the rule's tool to `autoreview-terraform`.
Each snapshot uses its own committed `.autoreview/config.yaml`. A case can
keep the Terraform source identical and turn the policy off in the after
commit to exercise activation independently of the detector. The same suite
can test a compliant configuration with the policy still enabled.

To check AWS Auto Scaling group tags, select Terraform paths and the exact,
case-sensitive tag keys that those groups must declare.

```yaml
artifactChecks:
  terraformPolicies:
    awsAutoScalingRequiredTags:
      - paths: ["infra/prod/aws/**/*.tf", "infra/prod/aws/**/*.tf.json"]
        requiredKeys: ["Owner", "CostCenter"]
```

Matching scopes combine their required keys. The check reads static `tag`
blocks and literal lists in legacy `tags` configurations. Dynamic blocks and
computed tag lists leave missing keys unresolved. The setting covers tags
declared on the group. Propagation to new instances is a separate setting.

Use `execProvisioners` when a repository disallows specific Terraform exec
provisioners for selected managed resources.

```yaml
artifactChecks:
  terraformPolicies:
    execProvisioners:
      - paths: ["infra/prod/**/*.tf", "infra/prod/**/*.tf.json"]
        resourceTypes: ["aws_instance"]
        checks: [localExec, remoteExec]
```

The policy follows the path of the resource declaration. It recognizes direct
`local-exec` and `remote-exec` labels in HCL and JSON. Omit `resourceTypes` to
apply the check to all managed resource types on the selected paths.

For Azure Defender pricing, a repository can select Terraform paths and
individual plan names. Omitting `resourceTypes` applies the policy to every
Defender plan declared in the selected files. An omitted AzureRM
`resource_type` uses the provider's `VirtualMachines` default.

```yaml
artifactChecks:
  terraformPolicies:
    azureDefenderStandardPricing:
      - paths: ["infra/prod/azure/**/*.tf"]
        resourceTypes: ["AppServices", "StorageAccounts", "VirtualMachines"]
```

The check reports declarations without a Standard tier when that tier is
required for the selected plan. Terraform expressions that do not resolve
to a literal remain unresolved. The configuration applies to the selected
Terraform declarations. It does not query deployed subscription settings.

Use `gcpPostgresDatabaseFlags` to configure Cloud SQL PostgreSQL database
flags. Write policy values as strings. The check compares string declarations
and the decimal strings Terraform derives from signed integer literals.
`requiredValues` requires a declared flag with the configured value.
`forbiddenValues` checks only explicitly declared bad values. Use either or
both in a path scope.

```yaml
artifactChecks:
  terraformPolicies:
    gcpPostgresDatabaseFlags:
      - paths: ["infra/prod/gcp/**/*.tf"]
        requiredValues:
          log_temp_files: "0"
        forbiddenValues:
          log_connections: ["off"]
```

The check uses literal PostgreSQL engine versions, complete settings blocks,
and unique flag declarations. Dynamic or competing flags stay unresolved.

Select S3 buckets that require Object Lock with `awsS3ObjectLock`.

```yaml
artifactChecks:
  terraformPolicies:
    awsS3ObjectLock:
      - paths: ["infra/releases/**/*.tf", "infra/releases/**/*.tf.json"]
        resourceTypes: ["aws_s3_bucket"]
```

The check reports an explicitly disabled modern Object Lock setting on a
selected, uniquely declared bucket. A linked standalone configuration,
computed value, legacy inline setting or delegated lifecycle leaves effective
ownership unresolved. Check retention and existing versioning separately.

Use `explicitEncryptionKeys` when selected Terraform resources must name
an encryption key rather than relying on the provider's defaults. Use
`resourceTypes` to select the applicable Terraform resource kinds, or
omit it to check every supported kind on the matching paths.

```yaml
artifactChecks:
  terraformPolicies:
    explicitEncryptionKeys:
      - paths: ["infra/prod/**/*.tf", "infra/prod/**/*.tf.json"]
        resourceTypes: ["aws_cloudwatch_log_group", "google_pubsub_topic", "azurerm_cosmosdb_account"]
```

This policy checks that the encrypted resource has an explicit provider
key argument. Use separate evidence for key ownership and whether
encryption is enabled in the deployed service.
For AzureRM-owned Cosmos DB accounts, use a versionless `key_vault_key_id`.
Exclude accounts managed through an external writer. A lifecycle declaration
that delegates this property leaves the account outside the check.

For selected `azurerm_batch_account` declarations, the policy checks the
Batch service data key. The pool allocation vault and auto-storage account
have separate encryption settings. A singleton account can declare
`encryption.key_vault_key_id` directly or delegate encryption to a typed
AzAPI update bound to that account. Unknown or competing writers leave
the effective key unresolved.

The same policy recognizes Lambda functions with a statically declared
nonempty environment, active EMRFS S3 encryption configured for SSE-S3,
and OpenSearch Serverless encryption policies with an AWS-owned key.
Select the declaration that controls each relevant encryption setting.

Select provider-specific database backup requirements with `databaseBackups`.
The matching Terraform paths can include `.tf` and `.tf.json` files.

```yaml
artifactChecks:
  terraformPolicies:
    databaseBackups:
      - paths: ["infra/prod/**/*.tf", "infra/prod/**/*.tf.json"]
        resourceTypes: ["aws_elasticache_cluster", "aws_elasticache_replication_group", "azurerm_postgresql_flexible_server", "google_sql_database_instance"]
```

The policy checks nonzero snapshot retention for supported Redis OSS clusters
and Redis OSS or Valkey replication groups, geo-redundant backup settings on
Azure Flexible Servers, and explicit backup activation on primary Cloud SQL.
Azure checks apply to directly managed default-mode servers and point-in-time
restores from a uniquely linked, same-engine source in the same Terraform module. Select Azure deployments
where geo-redundant backups are available. Updating that Azure setting can
require replacement.

Use `awsAthenaResultRequirements` to require a declared encryption option for
selected Athena results written to S3.

```yaml
artifactChecks:
  terraformPolicies:
    awsAthenaResultRequirements:
      - paths: ["infra/prod/aws/analytics/**/*.tf"]
        resourceTypes: ["aws_athena_database", "aws_athena_workgroup"]
        checks: ["explicitResultEncryption"]
```

The check reports an absent encryption block for a known database query-result
bucket or an enabled SQL workgroup with a declared, enforced S3 result path.
Managed results and client-selected destinations are outside this policy.
Athena and S3 service settings can already encrypt results independently.
[Athena results stored in S3](https://docs.aws.amazon.com/athena/latest/ug/encrypting-query-results-stored-in-s3.html)

Use `gcpLogging` to require the supported logging configuration on selected
Google Cloud resource types.

```yaml
artifactChecks:
  terraformPolicies:
    gcpLogging:
      - paths: ["infra/prod/gcp/**/*.tf"]
        resourceTypes: ["google_storage_bucket", "google_compute_subnetwork"]
```

The policy checks an explicit storage log destination, Cloud Data Fusion
logging, GKE intranode visibility, or subnet flow logs depending on the
resource kind. Omit `resourceTypes` to check all four supported kinds on the
selected paths. Autopilot already enables intranode visibility by default.
Proxy-only subnets do not support the Terraform flow logging block.
[Google Cloud GKE intranode visibility](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/intranode-visibility)

AutoReview reports obsolete TLS 1.0 and 1.1 literals for Azure SQL servers
and Storage accounts. If a repository requires declarations even where
AzureRM defaults to TLS 1.2, configure the explicit setting policy.

```yaml
artifactChecks:
  terraformPolicies:
    azureExplicitMinimumTls:
      - paths: ["infra/prod/azure/**/*.tf"]
        resourceTypes: ["azurerm_storage_account"]
```

Select `azurerm_mssql_server` to apply the declaration requirement to SQL
servers. SQL uses `minimum_tls_version = "1.2"` and Storage uses
`min_tls_version = "TLS1_2"`.
[Azure Storage TLS settings](https://learn.microsoft.com/en-us/azure/storage/common/transport-layer-security-configure-minimum-version)

Use `azurePrivateEndpoints` to require disabled public network access for
selected Azure resource declarations.

```yaml
artifactChecks:
  terraformPolicies:
    azurePrivateEndpoints:
      - paths: ["infra/prod/azure/**/*.tf"]
        resourceTypes: ["azurerm_data_factory", "azurerm_mssql_server"]
```

Also supported are Cognitive Services accounts, Azure Event Grid domains,
Azure Redis caches, and Azure Search services. An omitted value uses the provider's enabled
default for these resource types. Verify private connections and DNS
independently before disabling the public endpoint.
[Azure Private Link endpoints](https://learn.microsoft.com/en-us/azure/private-link/private-endpoint-overview)

Use `azureStorageTrustedServiceBypass` only for storage accounts that require
the trusted Azure service exception. Scope the account declaration, including
when its firewall lives in a separate `azurerm_storage_account_network_rules`
resource in the same module. The check covers a unique firewall that declares
`Deny` and a complete literal `bypass` list without `AzureServices`.

```yaml
artifactChecks:
  terraformPolicies:
    azureStorageTrustedServiceBypass:
      - paths: ["infra/prod/storage/account.tf"]
        resourceTypes: ["azurerm_storage_account"]
```

[Azure Storage network exceptions](https://learn.microsoft.com/en-us/azure/storage/common/storage-network-security-manage-exceptions)

Use `azureStorageQueueLogging` for selected Standard Storage or StorageV2
accounts that use Queue service. The check resolves diagnostic settings on
the exact Queue service ID and verifies StorageRead, StorageWrite, and
StorageDelete for one declared Log Analytics workspace. A linked classic
Queue logging resource can satisfy the policy when all three operations are
enabled. Unknown owners, destinations and selectors stay unresolved.

```yaml
artifactChecks:
  terraformPolicies:
    azureStorageQueueLogging:
      - paths: ["infra/prod/queue/account.tf"]
        resourceTypes: ["azurerm_storage_account"]
```

[Azure Queue log categories](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-logs/microsoft-storage-storageaccounts-queueservices-logs)

Use `azureDeploymentRequirements` for Azure Container Group ingress and
classic API Management network injection requirements, or to require encrypted
Automation variables in selected scopes.
Use `azurePerimeterRequirements` to require WAF for selected Azure
Application Gateways and Front Door routes.

```yaml
artifactChecks:
  terraformPolicies:
    azureDeploymentRequirements:
      - paths: ["infra/prod/azure/containers/**/*.tf"]
        checks: ["containerGroupPrivateNetwork"]
      - paths: ["infra/prod/azure/api/**/*.tf"]
        checks: ["apiManagementClassicVnetInjection"]
      - paths: ["infra/prod/azure/automation/**/*.tf"]
        checks: ["automationVariableEncryption"]
      - paths: ["infra/prod/azure/service-fabric/**/*.tf"]
        checks: ["serviceFabricEntraAuthentication"]
      - paths: ["infra/prod/azure/extension-free-vms/**/*.tf"]
        checks: ["disableVmExtensionOperations"]
    azurePerimeterRequirements:
      - paths: ["infra/prod/azure/gateway/**/*.tf"]
        checks: ["applicationGatewayWaf"]
      - paths: ["infra/prod/azure/frontdoor/**/*.tf"]
        checks: ["frontDoorWafAssociation"]
```

The Container Group check reports current public ingress declarations without
a subnet. Groups with no inbound IP stay quiet. The API Management check
reports classic Developer and Premium deployments that omit injection.
Choose the approved injection mode and a valid subnet for these services.
[Azure Container Groups in virtual networks](https://learn.microsoft.com/en-us/azure/container-instances/container-instances-virtual-network-concepts) · [API Management network options](https://learn.microsoft.com/en-us/azure/api-management/virtual-network-concepts)

The Automation check covers declared string, datetime, and integer variable
resources with `encrypted` omitted or explicitly false. Scope the policy to
assets that require encryption. Changing the setting on an existing variable
can require replacing it. [Azure Automation variables](https://learn.microsoft.com/en-us/azure/automation/shared-resources/variables)

The Service Fabric policy checks selected classic clusters that use client
certificates and have no Entra client configuration. Use a scope whose
authentication requirements call for Entra. [Service Fabric Microsoft Entra setup](https://learn.microsoft.com/en-us/azure/service-fabric/service-fabric-cluster-creation-setup-azure-ad-via-arm)

The VM policy applies to selected extension-free AzureRM Linux and Windows
VMs with a provider-managed OS profile and a known enabled agent. It checks
whether `allow_extension_operations` explicitly disables extension operations.
Check for installed extensions and approved service dependencies before
changing an existing VM. [Azure VM extensions](https://learn.microsoft.com/en-us/azure/virtual-machines/extensions/overview)

The Application Gateway check covers a proven Basic backend route with one HTTP listener.
It reports Standard_v2 without WAF, an explicit inline disable on WAF_v2,
and an explicitly disabled linked policy. A listener policy takes
precedence over the gateway policy. Computed associations, external
policies, and path-based routing require separate evidence.
[Application Gateway WAF policies](https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/policy-overview)

The Front Door check resolves a selected enabled Standard or Premium route
and its declared endpoint and custom domains. It looks for an enabled
same-profile WAF policy whose association covers the route domains.
Computed, external, or partially resolved associations stay quiet.
[Azure Front Door WAF](https://learn.microsoft.com/en-us/azure/frontdoor/secure-front-door)

Use `azureAppServiceLogging` to require selected logging channels on
Windows Web Apps and slots. Legacy App Service resources also match when
their scope selects them. Use legacy scopes only for known Windows plans.

```yaml
artifactChecks:
  terraformPolicies:
    azureAppServiceLogging:
      - paths: ["infra/prod/azure/web/**/*.tf"]
        resourceTypes: ["azurerm_windows_web_app", "azurerm_windows_web_app_slot"]
        channels: ["detailedErrors", "failedRequests", "httpAccess"]
```

The policies check the resource declaration. Verify access, retention, and
delivery separately.
[Windows App Service diagnostic logging](https://learn.microsoft.com/en-us/azure/app-service/troubleshoot-diagnostic-logs#overview-of-log-types)

Use `awsNetworkAclRequirements` to review selected AWS network ACL entries
with a resolvable same-module subnet association.

```yaml
artifactChecks:
  terraformPolicies:
    awsNetworkAclRequirements:
      - paths: ["infra/prod/aws/**/*.tf"]
        checks: ["noEffectiveAllProtocols", "noWorldSensitiveIngress"]
```

The checks evaluate world IPv4 and IPv6 prefixes in priority order. Complex
overrides, computed bindings, and partially covered address ranges stay
unresolved. Routes and return traffic determine actual connectivity.
[Amazon VPC network ACLs](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html)

Use `azureFlexibleDatabaseSettings` for explicit parameters on Azure
PostgreSQL and MySQL Flexible Server with a directly referenced local server.

```yaml
artifactChecks:
  terraformPolicies:
    azureFlexibleDatabaseSettings:
      - paths: ["infra/prod/azure/db/**/*.tf"]
        checks: ["secureTransport", "logCheckpoints", "logConnections", "connectionThrottling"]
```

Transport checks cover supported PostgreSQL and MySQL versions. PostgreSQL
logging and throttling checks consider the parameter's version support. Add
`explicitTls13Floor` to flag explicit TLS 1.2 on supported versions. The
parameter checks leave omitted values, computed values, and ambiguous
ownership unresolved.
[Azure PostgreSQL server parameters](https://learn.microsoft.com/en-us/azure/postgresql/server-parameters/concepts-server-parameters)

Use `gcpComputeRequirements` to select `shieldedSecureBoot`, `shieldedVtpm`,
`inheritedOsLogin`, or `inheritedSerialConsole` for reviewed guest settings.
Secure Boot and vTPM currently require a recognized Debian 12 boot image.
Inherited checks resolve the same explicit project in the Terraform module.
An instance override, a computed project, or a Terraform override can leave
inheritance unresolved. Organization policies and applied project state are
external deployment inputs.
[Compute Engine Shielded VM settings](https://docs.cloud.google.com/compute/shielded-vm/docs/modifying-shielded-vm)
