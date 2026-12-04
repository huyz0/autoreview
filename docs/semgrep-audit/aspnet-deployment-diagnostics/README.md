# ASP.NET deployment diagnostics fixture batch

This batch tracks four partial mappings at Semgrep pin `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. The test-built baseline is checkpoint `e74c388fd1a334bb4be7911f298009635ac1d2d9`, executable SHA-256 `1ede733adc76b6428b531ff33f13b06edf89b4e23f27faf4906e25587278f583`.

Run the Python script with a test-built CLI and pinned Git checkout. It builds three fixture repositories without compiling C#, serving the ASP.NET apps or invoking a transformation tool. Each case requires the exact native rule IDs and line locations with no analysis skips.

```sh
python3 replay.py /path/to/autoreview /path/to/semgrep-rules \
  e74c388fd1a334bb4be7911f298009635ac1d2d9 --receipt baseline.json
```

## Pinned mappings

| Pinned definition and rule | Native rule and anchors | Remaining difference |
| --- | --- | --- |
| `csharp/dotnet/security/net-webconfig-debug.yaml` · `net-webconfig-debug` | `aspnet-web-config-debug-enabled`. Raw positive 5 and clean 16 produce no hits. The positive normalizes to native attribute line 7. | The generic definition matches wildcard filenames and snippets. Native requires a single parseable `Web.config` XML document with a valid `system.web` section. It reports each explicit setting in its declared scope. Neither rule proves which build transform or deployed file applies. |
| `csharp/dotnet/security/net-webconfig-trace-enabled.yaml` · `net-webconfig-trace-enabled` | `aspnet-web-config-trace-enabled`. Raw positive 9 and clean 16, 28 produce no hits. The positive normalizes to native attribute line 9. | `localOnly="true"` and `pageOutput="false"` limit display or destination while leaving tracing enabled. Report an enabled setting without assuming public trace exposure. An external machine-level policy can affect effective trace output. |
| `csharp/dotnet/security/audit/open-directory-listing.yaml` · `open-directory-listing` | `csharp-aspnet-directory-browsing-enabled`. Raw marker lines 6, 12 and controls 24, 27 stay quiet. Namespaced `Startup.Configure` wrappers keep the same result. | `AddDirectoryBrowser` alone registers services. The marker for `UseDirectoryBrowser(DirectoryBrowserOptions)` represents actual middleware registration, which native currently misses. It does report direct zero-argument calls on a typed receiver in `Configure`. It does not prove route reachability or public access. |
| `csharp/lang/security/stacktrace-disclosure.yaml` · `stacktrace-disclosure` | `csharp-aspnet-unguarded-developer-exception-page`. Raw positive 6, 39 and controls 20, 32, 46 stay quiet with or without explicit imports. | The pin checks negative and nonstandard environment names in legacy Startup. Native only handles a narrow top-level stock `WebApplication` pipeline and unconditional zero-argument explicit activation. Its baseline silence for Development guards gives no evidence of predicate evaluation. |

The normalized XML cases split concatenated roots, turn Semgrep markers into XML comments and use the actual `Web.config` filename. The normalized C# cases isolate repeated `Configure` methods in separate classes with stock imports. Directory fixture wrappers provide the argument array used by the original sketch. No rule annotation or API call is removed, and the receipt records offsets and file hashes. Both positive XML documents also enable the other diagnostic and therefore each produce a second exact native hit.

## Authored controls

| Control | Observed exact behavior | What to verify after an improvement |
| --- | --- | --- |
| `classic/active`, `classic/explicit-off` and `core/iis` | Both exact classic rules report lines 3 and 4 for enabled System.Web configuration. Explicit false and the ASP.NET Core IIS configuration stay quiet. | Keep generation and section ownership explicit. |
| `classic/child-override` and `classic/child-enable` | Parent enablement reports 3 and 4 even when the named child overrides it. Child-only enablement reports 8 and 9. | Do not describe an entire site as uniformly enabled when assignment is scoped. Suppressing a parent finding requires an explicitly selected child target or equivalent evidence. |
| `classic/transformed` and `classic/deployed` | Source `Web.config` reports 3 and 4 beside a quiet release transform. A separately supplied final deployed artifact stays quiet. | Do not infer the active transform from the sibling file alone. Require a selected release/deployment input before treating the base attributes as replaced. |
| `classic/machine-policy` | Site `Web.config` reports 3 and 4. The optional machine configuration fixture produces no native hit. | Repository proximity does not prove which server applies `Machine.config`. Retail mode can disable trace output and debug capabilities, but Microsoft documents that `debug="true"` still affects the request timeout. |
| `core/directory-startup` | Zero-argument registration reports 12. Typed options at 22 and Development-only branch at 33 stay quiet. | Report the typed options call with stock ownership. Keep the Development-only branch clean where the same host environment is proved. |
| `core/directory-direct`, `core/directory-fileserver` and their controls | The served minimal app activation and enabled file-server option both stay quiet at line 6. Registration-only, unserved other app, explicit false, and effective false override stay quiet. | Recognize direct stock middleware on the served minimal app and `UseFileServer` with proven effective `EnableDirectoryBrowsing=true`. Ignore registration-only and unresolved or changed state. |
| `core/exception-direct`, `core/exception-pipeline`, `core/exception-nondevelopment`, and `core/exception-bound-startup` | The narrow unconditional minimal app reports 4. Extra HTTPS middleware at 4 blocks the report for line 5. The modern negative environment guard at 6 and known `UseStartup<Startup>` at line 19 are also quiet. | Preserve proof across an innocuous stock middleware call. Distinguish explicit reachable non-Development activation from a same-host Development guard. |
| `core/exception-development`, `core/exception-unknown-environment`, `core/exception-other-app`, `core/exception-auto-development`, `core/homonym` | All stay quiet. | Keep stock Development guards, unknown environment values, other app instances, framework-managed Development behavior and unrelated methods separate. |

## Shared proof and provider constraints

For ASP.NET Core, identify one supported hosting shape at a time. Start with an app built by a bound stock `WebApplication.CreateBuilder` and the same instance passed to the middleware and `Run`. A separate stock `UseStartup<T>` adapter can establish the installed legacy pipeline and its environment parameter. Carry that identity through recognized middleware and guards. Match only the stock extensions, a recognized method signature, and a bound environment predicate on the same host. Keep custom helper calls, unknown environment names, multiple app identities and cross-file routes unresolved. Directory browsing options require last-known property state and any unknown/escaped options should prevent a claim about effective enablement.

For classic ASP.NET, an explicit XML flag documents the declaration in the changed scope. Effective deployment diagnosis requires an identified application scope and actual selected deployment configuration. Keep local-only tracing, page output, location inheritance, selected release/publication transforms and server machine policy explicit. This lets the same underlying proof concept apply without conflating System.Web configuration with ASP.NET Core startup.

- Microsoft documents deployed Web.config transforms, applying selected configurations, and release templates that remove the compilation debug attribute. [Classic Web.config File Transformations](https://learn.microsoft.com/en-us/aspnet/web-forms/overview/deployment/visual-studio-web-deployment/web-config-transformations) · [Configuration transformation syntax](https://learn.microsoft.com/en-us/previous-versions/aspnet/dd465326%28v%3Dvs.110%29)
- Microsoft documents `retail`, its trace and debug effects, and the remaining request timeout behavior. The trace section specifies `Enabled`, `LocalOnly`, and `PageOutput` independently. [Retail property](https://learn.microsoft.com/en-us/dotnet/api/system.web.configuration.deploymentsection.retail?view=netframework-4.8.1) · [IIS TraceSection](https://learn.microsoft.com/en-us/iis/wmi-provider/tracesection-class)
- ASP.NET Core registers directory-browser services separately from middleware. `UseFileServer` can also activate directory browsing when the option is enabled. [Serve static files in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/static-files?view=aspnetcore-10.0)
- ASP.NET Core's stock minimal host adds the Developer Exception Page automatically in Development. Earlier templates register it explicitly under an environment guard. [ASP.NET Core middleware](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/middleware) · [Handle errors in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/error-handling?view=aspnetcore-8.0)

## Candidate replay

Use `--candidate` to verify the two expanded ASP.NET Core IDs with a
test-built CLI. Candidate `4b7ef8bd` reports the normalized directory
options call at line 19 and the authored top-level and typed startup forms.
The developer exception page findings include a stock pipeline with HTTPS
redirection and proven negative Development checks on modern and legacy
hosts. The classic XML anchors and all clean controls remain unchanged.
The run completed without analysis skips.
