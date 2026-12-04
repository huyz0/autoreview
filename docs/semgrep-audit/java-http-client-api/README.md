# Java HTTP client endpoint evidence

This batch compares six pinned API definitions that inspect static endpoint schemes. The Java tree at Semgrep pin `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2` has four language correctness definitions and no JUnit package. Three of those four definitions already have covered verdicts. The six transport rows provide a related API-contract batch using bound calls and literal endpoint configuration.

The archived test-built AutoReview CLI came from detector source `abd9aea2feee84d7b3c203e0d28899bdae0e7e82`, which is code-equivalent to checkpoint `c113ce40e1c5323cc3b222d15bd0d2cf107e131f`. The executable SHA-256 is `ffabfcdf9afcb88fe43ad32e6eb34d9364a930c77991ae7a06ab38611e77c43b`, matching the checkpoint receipt.

Run the Python replay against the test-built CLI and pinned upstream Git checkout. It uses separate temporary Git repositories and static diff review with four exact IDs in `AUTOREVIEW_FIXTURE_RULE_IDS`. Java is parsed without compiling the fixture files or opening a network connection.

```sh
python3 replay.py /path/to/autoreview /path/to/semgrep-rules \
  abd9aea2feee84d7b3c203e0d28899bdae0e7e82 --receipt baseline.json
```

## Mapping matrix

Paths in this table are relative to `problem-based-packs/insecure-transport/`. The upstream rule ID is each definition's basename. The matching pinned fixture uses the same path with `.java`. The bound run prepends the imports in the receipt and uses distinct fixture paths. Its native report anchors may point to API operations downstream from the upstream annotation.

| Upstream definition | Exact native ID and anchors | Remaining semantic difference |
| --- | --- | --- |
| `java-stdlib/http-components-request.yaml` | `java-apache-httpclient-cleartext-request`. Raw positives 4, 11, 18 yield zero exact hits. With five imports, finds transport calls at 11, 18, 24, corresponding to raw operation lines 6, 13, 19. | Apache 4 factories and supported method types are bound. The pin does not include a resolved Apache 5 version, mutable request target, alternate execute-style target, or configured client. |
| `java-stdlib/httpclient-http-request.yaml` | `java-jdk-httpclient-cleartext-request`. Raw positives 6, 19, 35, 54, 69, 83 yield zero exact hits. With thirteen imports, all six report at 19, 32, 48, 67, 82, 96. | The JDK detector requires a stock client, recognized request builder and a visible transfer. Direct chained URI reassignment already uses the final value. Split builder updates and chained immutable string aliases remain gaps. |
| `java-stdlib/httpget-http-request.yaml` | `java-apache-httpclient-cleartext-request`. Unaltered fixture is imported already. Positives 12 and 19 report at execute calls 13 and 20. | The pinned patterns also name openConnection and construction contexts. Effective absolute URL and an execution boundary are needed for a proven cleartext transfer. An Apache 5 request and a changed Apache 4 URI remain useful extensions. |
| `java-stdlib/httpurlconnection-http-request.yaml` | `java-jdk-httpurlconnection-cleartext-request`. Raw positives 4, 15, 26, 33 yield zero exact hits. With five imports, finds URL constructor anchors 9, 20, 31, corresponding to 4, 15, 26. | Raw line 35 calls `getResponseCode` on a variable declared as `URLConnection`, which lacks that member. Authored controls verify the cast and getInputStream cases and expose missing `URI.toURL().openStream()` support. |
| `java-spring/spring-http-request.yaml` | `java-spring-resttemplate-cleartext-request`. Raw positives 4, 10, 17, 24, 30, 37, 44, 54, 64 yield zero exact hits. With five imports, finds calls at 10, 17, 62, corresponding to raw operation lines 5, 12, 57. | The pinned `delete(URI, Object)` shape and external `doExecute` calls do not demonstrate usable public overloads. Line 48 uses loopback, currently suppressed. Line 64 misspells the declared type. Some reported fixtures are schematic, such as applying a void result in a return statement. Authored controls use valid calls and demonstrate fixed-authority path templates and directly repeated stock-client calls that could be proved. |
| `java-stdlib/unirest-http-request.yaml` | Gap. Upstream annotations 4 and 14. Raw lines 15 and 35 lack a leading dot on a member call. The coverage-complete normalized copy adds the dots and the Unirest 4 import without producing any mapped native hit. | Unirest requires a new provider adapter. Import-owned request creation from a known package is only the first step. Require a documented terminal response method on that request, and retain HTTPS, same-name, dynamic and builder-only controls. |

The raw Unirest fixture triggers four coverage diagnostics due to the syntax error. The scoped receipt retains those diagnostics. Both the bound fixtures and authored source replays complete without analysis skips.

## Authored controls

| Fixture | Baseline exact anchors | Distinct semantics |
| --- | --- | --- |
| `JdkRequests.java` | JDK HttpClient 14, 25 and URLConnection 38, 43 | HTTPS, dynamic endpoints, loopback, an unused built request and an overwritten initial HTTP URI stay quiet. A split builder update at 29, immutable string alias at 34 and direct stream activation at 45 are additional positive cases for future work. |
| `ApacheRequests.java` | Apache 10 and 13 | The same Apache rule reports loopback at 13, unlike the JDK or Spring rules. The known string inside `URI.create` at 16, known effective HTTP mutation used at 24 and the Apache 5 response-handler call at 30–32 are missing. The reversed mutation at 18–20 remains quiet. |
| `SpringRequests.java` | Spring 11, 41 | A fixed remote authority with a path variable at 31 is a useful case. A variable authority at 36 and injected receiver at 55 stay unknown. Stock-client repeated requests at 47 and a field at 51 are currently quiet. Treat field ownership and custom request factories separately from local literal path templates. |
| `UnirestRequests.java` | No mapped native rule | Documented direct transfer at 7 and a bound configured request activating at 14. HTTPS, dynamic, loopback, and the builder left unused at 11 are controls. |
| `LocalHomonyms.java` and `InvalidDestinations.java` | No exact native hits | Local APIs using familiar names are unrelated. Malformed percent encoding, opaque URI syntax and a nonnumeric port do not form supported JDK HTTP destinations. |

## Narrow shared capability

Reuse the existing Java type and binding checks. Resolve a stable local alias through a bounded acyclic chain whose declarations precede use and whose bindings remain unchanged. Allow recognized endpoint wrappers only when their owner, argument slot and overload are proven. Keep string, URI and URL identity separate.

For mutable requests, carry the last effective destination through recognized setter calls on a proven unaliased object before the transfer site. Start with operations in the same straight-line block. Suppress evidence when the receiver may escape, control flow can select another assignment, or an unrecognized setter could change the target. The same primitive can help split JDK builders and Apache `setURI`; it does not justify accepting unrelated builder or method names.

Only introduce Spring template parsing for a stock, unmodified client and a known fixed authority. A URI template's path placeholders need not obscure a literal scheme and host. A dynamic authority, invalid destination, custom handler or unknown request factory still needs stronger evidence. Document loopback policy independently before changing Apache's current finding.

## Provider API references

- JDK `HttpClient.send` and `sendAsync` use an already built request. The mutable request builder documents `uri` as a setter. [HttpClient](https://docs.oracle.com/en/java/javase/25/docs/api/java.net.http/java/net/http/HttpClient.html) · [HttpRequest.Builder](https://docs.oracle.com/en/java/javase/25/docs/api/java.net.http/java/net/http/HttpRequest.Builder.html)
- A URLConnection can be configured before connection, while `URL.openStream()` opens and reads in one call. The HTTP-specific status method is on `HttpURLConnection`. [URL](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/net/URL.html#openStream()) · [URLConnection](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/net/URLConnection.html) · [HttpURLConnection](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/net/HttpURLConnection.html)
- Apache 4 request instances expose `setURI`. Apache 5 uses different package names and supports response handlers that close response resources. [Apache HttpClient 4.5.14 HttpRequestBase](https://hc.apache.org/httpcomponents-client-4.5.x/current/httpclient/apidocs/org/apache/http/client/methods/HttpRequestBase.html) · [Apache HttpClient 5.5.2 HttpClient](https://hc.apache.org/components/httpcomponents-client-5.5.x/5.5.2/httpclient5/apidocs/org/apache/hc/client5/http/classic/HttpClient.html)
- The Spring 6.2 API supports URI objects and string templates with expansion variables. It documents `doExecute` as protected. [Spring 6.2 RestTemplate](https://docs.spring.io/spring-framework/docs/6.2.0/javadoc-api/org/springframework/web/client/RestTemplate.html)
- Unirest documents the terminal `asString` and `asJson` calls, and version 4 renamed the core package from `kong.unirest` to `kong.unirest.core`. Model each supported package and version independently. [Unirest request guide](https://kong.github.io/unirest-java/requests/) · [Unirest upgrade guide](https://kong.github.io/unirest-java/upgrade-guide/)

## Candidate replay

Candidate `8a3efd15` preserves all baseline exact anchor sets. It adds two
normalized Unirest positives and exact authored positives for the JDK split
builder and immutable aliases, URL stream activation, effective Apache URI
updates, the Apache 5 response-handler overload, and Spring path templates.
Use `--candidate` with the test-built CLI to assert the new anchors. The
candidate receipt retains the four raw Unirest coverage diagnostics. Both
normalized and authored replays complete without coverage diagnostics.

```sh
python3 replay.py /path/to/autoreview /path/to/semgrep-rules \
  8a3efd15 --candidate --receipt candidate.json
```
