"""Benign ASP.NET Core source for static-only antiforgery replay."""

from textwrap import dedent


PROGRAM = "Program.cs"
CONTROLLER = "Controllers/PreferencesController.cs"
COOKIE = "CookieAuthenticationDefaults.AuthenticationScheme"
BEARER = "JwtBearerDefaults.AuthenticationScheme"
JWT_USING = "using Microsoft.AspNetCore.Authentication.JwtBearer;\n"
COMMON_USINGS = """\
using System.Threading;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
"""


def project(name):
    dependency = ""
    sdk_defaults = ""
    if name == "mvc-web-template":
        sdk_defaults = """\
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
"""
    if "bearer" in name:
        dependency = """\
  <ItemGroup>
    <PackageReference Include="Microsoft.AspNetCore.Authentication.JwtBearer" Version="8.0.0" />
  </ItemGroup>
"""
    return f"""\
<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
{sdk_defaults}  </PropertyGroup>
{dependency}</Project>
"""


def program(*, authentication="AddCookie()", filter_line=None, mvc=False,
            antiforgery_services=False, middleware=False, routes=""):
    source = COMMON_USINGS
    if authentication == "AddJwtBearer()":
        source += JWT_USING
    source += f"""
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthentication().{authentication};
builder.Services.AddAuthorization();
"""
    if mvc:
        configurator = f"options => options.Filters.Add({filter_line})" if filter_line else ""
        source += f"builder.Services.AddControllersWithViews({configurator});\n"
    if antiforgery_services:
        source += "builder.Services.AddAntiforgery();\n"
    source += """
var app = builder.Build();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
"""
    if middleware:
        source += "app.UseAntiforgery();\n"
    if mvc:
        source += "app.MapControllers();\n"
    if routes:
        source += dedent(routes).lstrip() + "\n"
    source += "app.Run();\n"
    if routes:
        source += "\npublic static class PreferenceState { public static int Value; }\n"
    return source


def controller(actions, *, scheme=COOKIE, class_attribute="", extra_types=""):
    imports = COMMON_USINGS + (JWT_USING if scheme == BEARER else "")
    return f"""{imports}
namespace Audit.Controls;

[Route("preferences")]
[Authorize(AuthenticationSchemes = {scheme})]
{class_attribute}public sealed class PreferencesController : Controller
{{
    private static int preference;

{actions}
}}
{extra_types}
"""


def action(name, expectation, *, method="Post", attrs="", source="[FromForm] int value",
           body=None):
    body = body or "        Interlocked.Exchange(ref preference, value);\n        return NoContent();"
    return f"""\
    [Http{method}("{name}")] // control: {expectation}
{attrs}    public IActionResult {name}({source})
    {{
{body}
    }}
"""


def mvc_case(actions, *, filter_line=None, scheme=COOKIE, class_attribute="",
             extra_types=""):
    auth = "AddJwtBearer()" if scheme == BEARER else "AddCookie()"
    return {
        PROGRAM: program(authentication=auth, mvc=True, filter_line=filter_line),
        CONTROLLER: controller(actions, scheme=scheme, class_attribute=class_attribute,
                               extra_types=extra_types),
    }


def route(name, expectation, handler, *, scheme=COOKIE, metadata="", method="Post",
          builder=None):
    bind = f"var {builder} = " if builder else ""
    return f"""\
{bind}app.Map{method}("/{name}", // control: {expectation}
    {handler})
    .RequireAuthorization(policy => policy.AddAuthenticationSchemes({scheme}).RequireAuthenticatedUser()){metadata};
"""


FORM_FILE = """\
([FromForm] IFormFile value) =>
{
    Interlocked.Exchange(ref PreferenceState.Value, (int)value.Length);
    return Results.NoContent();
}"""
MANUAL_FORM = """\
async (HttpContext context) =>
{
    await context.Request.ReadFormAsync();
    Interlocked.Exchange(ref PreferenceState.Value, 1);
    return Results.NoContent();
}"""
EXPLICIT_VALIDATE_FORM = """\
async (HttpContext context, IAntiforgery antiforgery) =>
{
    await antiforgery.ValidateRequestAsync(context);
    await context.Request.ReadFormAsync();
    Interlocked.Exchange(ref PreferenceState.Value, 1);
    return Results.NoContent();
}"""
ISSUE_ONLY = EXPLICIT_VALIDATE_FORM.replace(
    "await antiforgery.ValidateRequestAsync(context);",
    "antiforgery.GetAndStoreTokens(context);",
)
CHECK_AND_IGNORE = EXPLICIT_VALIDATE_FORM.replace(
    "await antiforgery.ValidateRequestAsync(context);",
    "await antiforgery.IsRequestValidAsync(context);",
)

CASES = {
    "mvc-action-policies": mvc_case("\n".join((
        action("SavePreference", "cookie-form-unprotected"),
        action("ValidatePreference", "action-validate-protected",
               attrs="    [ValidateAntiForgeryToken]\n"),
        action("AutoValidatePreference", "action-auto-validate-protected",
               attrs="    [AutoValidateAntiforgeryToken]\n"),
        action("FormConsumesPreference", "simple-form-consumes-unprotected",
               attrs='    [Consumes("application/x-www-form-urlencoded")]\n'),
        action("JsonOnlyPreference", "json-only-body-outside-form-contract",
               attrs='    [Consumes("application/json")]\n', source="[FromBody] int value"),
        action("ReadOnlyPreference", "no-proven-mutation",
               source="", body="        return Ok(Volatile.Read(ref preference));"),
        action("HiddenPreference", "non-action", attrs="    [NonAction]\n"),
        action("AnonymousPreference", "allow-anonymous-outside-cookie-proof",
               attrs="    [AllowAnonymous]\n"),
        action("DeletePreference", "delete-without-proven-form-method-override",
               method="Delete"),
    ))),
    "mvc-controller-policy": mvc_case(
        action("SavePreference", "controller-auto-validate-protected"),
        class_attribute="[AutoValidateAntiforgeryToken]\n",
    ),
    "mvc-global-policy": mvc_case("\n".join((
        action("SavePreference", "global-auto-validate-protected"),
        action("IgnorePreference", "action-ignore-overrides-global",
               attrs="    [IgnoreAntiforgeryToken]\n"),
    )), filter_line="new AutoValidateAntiforgeryTokenAttribute()"),
    "mvc-global-higher-order": mvc_case(
        action("IgnorePreference", "higher-order-global-still-protects",
               attrs="    [IgnoreAntiforgeryToken(Order = 1000)]\n"),
        filter_line="new AutoValidateAntiforgeryTokenAttribute { Order = 1100 }",
    ),
    "mvc-bearer-only": mvc_case(
        action("SavePreference", "bearer-only-outside-cookie-proof"), scheme=BEARER,
    ),
    "mvc-lookalike-filter": mvc_case(
        action("SavePreference", "custom-annotation-does-not-validate",
               attrs="    [ValidateAntiForgeryToken]\n"),
        extra_types="public sealed class ValidateAntiForgeryTokenAttribute : System.Attribute {}\n",
    ),
    "mvc-web-template": {
        PROGRAM: program(mvc=True)
        .replace("using Microsoft.AspNetCore.Builder;\n", "")
        .replace("using Microsoft.Extensions.DependencyInjection;\n", "")
        .replace("var builder =", "WebApplicationBuilder builder =")
        .replace("var app =", "WebApplication app =")
        .replace("app.UseRouting();", "app.UseHttpsRedirection();\napp.UseStaticFiles();\napp.UseRouting();"),
        CONTROLLER: controller("\n".join((
            action("SavePreference", "web-template-cookie-form-unprotected"),
            action("ValidatePreference", "web-template-action-validate-protected",
                   attrs="    [ValidateAntiForgeryToken]\n"),
        ))),
    },
    "minimal-cookie-file-policy": {PROGRAM: program(
        antiforgery_services=True, middleware=True,
        routes=route("file-automatic", "inferred-file-protected", FORM_FILE)
        + route("file-disabled", "effective-metadata-disabled", FORM_FILE,
                metadata=".DisableAntiforgery()")
        + route("file-apparently-reenabled", "final-disable-outranks-later-ordinary-metadata", FORM_FILE,
                metadata=".DisableAntiforgery().WithMetadata(new RequireAntiforgeryTokenAttribute())")
        + route("file-disable-last", "final-disable-outranks-earlier-ordinary-metadata", FORM_FILE,
                metadata=".WithMetadata(new RequireAntiforgeryTokenAttribute()).DisableAntiforgery()")
        + route("file-final-override", "later-final-convention-restores-validation", FORM_FILE,
                metadata=".DisableAntiforgery()", builder="selected")
        + "selected.Finally(endpoint => endpoint.Metadata.Add(new RequireAntiforgeryTokenAttribute()));\n",
    )},
    "minimal-metadata-missing-middleware": {PROGRAM: program(
        antiforgery_services=True,
        routes=route("file-unconfigured", "metadata-requires-missing-middleware", FORM_FILE),
    )},
    "minimal-cookie-manual-form": {PROGRAM: program(
        antiforgery_services=True, middleware=True,
        routes=route("manual", "manual-form-no-required-metadata", MANUAL_FORM)
        + route("manual-metadata", "manual-form-reads-validation-feature", MANUAL_FORM,
                metadata=".WithMetadata(new RequireAntiforgeryTokenAttribute())")
        + route("manual-validated", "explicit-validation-dominates-mutation", EXPLICIT_VALIDATE_FORM)
        + route("manual-issued", "token-issuance-does-not-validate", ISSUE_ONLY)
        + route("ignored-validation-result", "ignored-validity-boolean", CHECK_AND_IGNORE)
        + route("manual-delete", "delete-outside-middleware-method-scope", MANUAL_FORM,
                method="Delete", metadata=".WithMetadata(new RequireAntiforgeryTokenAttribute())"),
    )},
    "minimal-bearer-only": {PROGRAM: program(
        authentication="AddJwtBearer()", antiforgery_services=True, middleware=True,
        routes=route("bearer-form", "bearer-only-outside-cookie-proof", FORM_FILE,
                     scheme=BEARER, metadata=".DisableAntiforgery()"),
    )},
}
