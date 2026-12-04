# ASP.NET Core MVC and minimal antiforgery coverage

This static audit uses Semgrep a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2 and the test-built AutoReview CLI for 474e7aa0d627b446f0cfdad49def653c3e177052. The archive SHA-256 is f7c2d2f49c4a3e52ad741d419e592dd31880f1d8da54313ae043c6cac6f3b5d2. The worktree begins at fab01812. Only one pinned C# rule directly targets this contract. The replay uses unmodified pinned bytes and 30 control anchors across eleven independent net8.0 projects. It does not build or start applications, make requests, or run fixture bodies.

## Pinned rule and exact existing behavior

mvc-missing-antiforgery marks lines 20 and 26 positive and lines 32, 39 and 47 clean. Its lexical match requires a public IActionResult method with one of four unsafe method attributes and an MVC using. It suppresses any Consumes annotation and the recognized ValidateAntiForgeryToken shape. The fixture declares a controller and method attributes without proving a hosted endpoint, effective authentication mode, global filters, or a complete project. Raw syntax is preserved for comparison.

No native AutoReview antiforgery rule maps to this pin at the archived checkpoint. The strict repeat reproduced exact report contents in 2.859 seconds over both static runs. The raw run recorded one unrelated duplicate-code-block finding. The authored run recorded 17 duplicate-code-block and 40 duplicate-code-block-cross-file findings from parallel case bodies. Neither run had analysis coverage skips. PID 1 stayed at 39 zombies with zero adoptions.

## MVC policy and scope

For the known MVC implementation, identify the exact served WebApplication and the registered MVC options. Resolve stock action attributes, controller attributes and global filters into effective filter order. MVC chooses the last matching authorization policy from the ordered filter collection. Explicit Order takes precedence over scope. At equal order, the more specific action-level IgnoreAntiforgeryToken can override a controller or global validating filter. The automatic validator checks unsafe methods and the explicit validator checks the selected action. [Microsoft MVC antiforgery filters](https://learn.microsoft.com/aspnet/core/security/anti-request-forgery?view=aspnetcore-8.0) · [MVC effective filter selection source](https://github.com/dotnet/aspnetcore/blob/v8.0.0/src/Mvc/Mvc.Abstractions/src/Filters/FilterContext.cs) · [MVC filter order and scope source](https://github.com/dotnet/aspnetcore/blob/v8.0.0/src/Mvc/Mvc.Core/src/Filters/FilterDescriptorOrderComparer.cs)

| Authored module and anchor | Grounded effect |
| --- | --- |
| mvc-action-policies lines 18 and 41 | Served cookie-authenticated POST with a typed form parameter and a visible shared-state write. The selected action has no effective validator. The form Consumes annotation at 41 still admits a standard form content type. |
| mvc-action-policies lines 25 and 33 | The exact action attribute validates. |
| mvc-controller-policy line 19 | The controller's automatic validator is effective. |
| mvc-global-policy lines 18 and 25 | The global automatic validator covers 18. Equal-order action ignore at 25 disables that protection. |
| mvc-web-template lines 18 and 25 | Web SDK implicit imports bind the typed host and setup calls. The stock middleware preserves both routes. The missing-filter case is at 18 and the explicit validator protects 25. |
| mvc-global-higher-order line 18 | The global filter's explicit higher Order keeps it effective. |
| mvc-lookalike-filter line 18 | A local attribute with the same short name is not an MVC validator. The known cookie form action has no other protection in the fixture. |
| mvc-action-policies lines 49, 57, 63, 71 and 79 | JSON-only body and media constraint, no proven mutation, non-action method, anonymous authorization exception, and DELETE without a proven form-method override. These stay outside the bounded finding. |
| mvc-bearer-only line 19 | The exact authorization attribute selects the registered stock bearer scheme. It supplies no cookie-authentication evidence. |

An exact JSON content restriction plus its stock body-binding path can take a request outside this narrow form rule. A general Consumes attribute says only which types the action accepts. It can include simple form types. Treat custom binders, formatter registrations, effective mixed authentication schemes, method rewriting, external filters and unresolved routing as separate conditions. [ConsumesAttribute source](https://github.com/dotnet/aspnetcore/blob/v8.0.0/src/Mvc/Mvc.Core/src/ConsumesAttribute.cs) · [Microsoft bearer authentication handler source](https://github.com/dotnet/aspnetcore/blob/v8.0.0/src/Security/Authentication/JwtBearer/src/JwtBearerHandler.cs)

The template-shaped project uses unconditional literal Nullable and ImplicitUsings settings. Its HTTPS redirection middleware passes requests already using HTTPS to the remaining pipeline. Static File Middleware checks for GET or HEAD before serving a file, so the verified cookie POST reaches MVC on HTTPS. The replay tests only the unchained framework calls before routing. [MSBuild SDK properties](https://learn.microsoft.com/dotnet/core/project-sdk/msbuild-props) · [HTTPS redirection middleware](https://github.com/dotnet/aspnetcore/blob/v8.0.0/src/Middleware/HttpsPolicy/src/HttpsRedirectionMiddleware.cs) · [Static File Middleware](https://github.com/dotnet/aspnetcore/blob/v8.0.0/src/Middleware/StaticFiles/src/StaticFileMiddleware.cs)

## Minimal endpoint metadata and middleware

Stock minimal form-file binding in .NET 8 infers required antiforgery metadata. The middleware evaluates effective IAntiforgeryMetadata only on relevant methods, including POST, PUT and PATCH. It records validation in IAntiforgeryValidationFeature and continues through the pipeline. The stock form feature checks that outcome when reading a form. Required endpoint metadata with missing middleware is rejected at endpoint dispatch. That setup failure neither demonstrates a protected route that runs nor an unprotected state mutation.

DisableAntiforgery adds a final convention. Ordinary WithMetadata calls are processed before final conventions, regardless of fluent call order. A later explicitly registered final convention on the same route can replace the effective metadata. The candidate should resolve these phases and endpoint ownership before treating a nearby requirement as effective. [ASP.NET Core 8 antiforgery release notes](https://learn.microsoft.com/aspnet/core/release-notes/aspnetcore-8.0?view=aspnetcore-8.0) · [Middleware source](https://github.com/dotnet/aspnetcore/blob/v8.0.0/src/Antiforgery/src/AntiforgeryMiddleware.cs) · [Stock form validation source](https://github.com/dotnet/aspnetcore/blob/v8.0.0/src/Http/Http/src/Features/FormFeature.cs) · [Endpoint dispatch source](https://github.com/dotnet/aspnetcore/blob/v8.0.0/src/Http/Routing/src/EndpointMiddleware.cs) · [DisableAntiforgery source](https://github.com/dotnet/aspnetcore/blob/v8.0.0/src/Http/Routing/src/Builder/RoutingEndpointConventionBuilderExtensions.cs) · [Endpoint convention ordering source](https://github.com/dotnet/aspnetcore/blob/v8.0.0/src/Http/Routing/src/RouteEndpointDataSource.cs)

| Authored module and anchor | Grounded effect |
| --- | --- |
| minimal-cookie-file-policy lines 20 and 48 | The file-binding default validates at 20. The later final convention on the same endpoint restores required validation at 48. |
| minimal-cookie-file-policy lines 27, 34 and 41 | The final opt-out leaves validation disabled. Ordinary requirement metadata added later in fluent order at 34 does not override the final convention. |
| minimal-metadata-missing-middleware line 19 | The metadata requires the middleware, which this app omits. The endpoint errors on dispatch. |
| minimal-cookie-manual-form lines 20, 45 and 54 | A manual read supplies no automatic route metadata. Token generation at 45 and an ignored Boolean validation result at 54 leave the mutation unguarded. Merely installing middleware does not protect every endpoint. |
| minimal-cookie-manual-form lines 28 and 36 | Explicit requirement metadata and the stock form read enforce validation at 28. A bound awaited ValidateRequestAsync before the mutation enforces it at 36. |
| minimal-cookie-manual-form line 63 and minimal-bearer-only line 21 | DELETE is outside the middleware method set. The bearer-only control is outside the proved cookie-authentication scope even though it explicitly opts out of antiforgery. |

## Proposed bounded mapping

Cover a served, cookie-authenticated POST action or endpoint that accepts a form and provably changes state on a path with no effective validation. Verify the same application's authentication registration and selected policy, the concrete form binding or read and a mutation reachable after it. Start with visible action/controller/global MVC filters and stock minimal route metadata and ordering. Inspect calls on the exact IAntiforgery service and require a throwing validation or a validity result checked before the mutation. Preserve the known quiet and non-applicable controls above. Custom endpoint conventions, method-overridden routes, external startup helpers, mixed cookie and bearer policies and inferred application state keep the overall mapping partial.

## Replay

~~~sh
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 150 -- \
  python3 docs/semgrep-audit/aspnet-antiforgery/replay.py \
    /workspace/audit-runtime/verified-clis/framework-perimeter-474e7aa0 \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/aspnet-antiforgery/baseline.json
~~~
