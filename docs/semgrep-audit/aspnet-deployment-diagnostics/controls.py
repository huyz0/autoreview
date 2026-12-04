"""Stock and non-applicable ASP.NET diagnostics configurations."""

CLASSIC = {
    "classic/active/Web.config": """<configuration>
  <system.web>
    <compilation debug="true" />
    <trace enabled="true" localOnly="true" pageOutput="false" />
  </system.web>
</configuration>
""",
    "classic/explicit-off/Web.config": """<configuration>
  <system.web>
    <compilation debug="false" />
    <trace enabled="false" />
  </system.web>
</configuration>
""",
    "classic/child-override/Web.config": """<configuration>
  <system.web>
    <compilation debug="true" />
    <trace enabled="true" />
  </system.web>
  <location path="Orders">
    <system.web>
      <compilation debug="false" />
      <trace enabled="false" />
    </system.web>
  </location>
</configuration>
""",
    "classic/child-enable/Web.config": """<configuration>
  <system.web>
    <compilation debug="false" />
    <trace enabled="false" />
  </system.web>
  <location path="Orders">
    <system.web>
      <compilation debug="true" />
      <trace enabled="true" />
    </system.web>
  </location>
</configuration>
""",
    "classic/transformed/Web.config": """<configuration>
  <system.web>
    <compilation debug="true" />
    <trace enabled="true" />
  </system.web>
</configuration>
""",
    "classic/transformed/Web.Release.config": """<configuration xmlns:xdt="http://schemas.microsoft.com/XML-Document-Transform">
  <system.web>
    <compilation xdt:Transform="RemoveAttributes(debug)" />
    <trace enabled="false" xdt:Transform="SetAttributes(enabled)" />
  </system.web>
</configuration>
""",
    "classic/deployed/Web.config": """<configuration>
  <system.web>
    <compilation />
    <trace enabled="false" />
  </system.web>
</configuration>
""",
    "classic/machine-policy/Resource/Machine.config": """<configuration>
  <system.web>
    <deployment retail="true" />
  </system.web>
</configuration>
""",
    "classic/machine-policy/Site/Web.config": """<configuration>
  <system.web>
    <compilation debug="true" />
    <trace enabled="true" localOnly="true" />
  </system.web>
</configuration>
""",
    "core/iis/Web.config": """<configuration>
  <location path="." inheritInChildApplications="false">
    <system.webServer>
      <aspNetCore processPath="dotnet" arguments="StoreDiagnostics.dll" hostingModel="inprocess" />
    </system.webServer>
  </location>
</configuration>
""",
}

DIRECTORY = {
    "core/directory-startup/Startup.cs": """using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.StaticFiles;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

sealed class Startup
{
    public void ConfigureServices(IServiceCollection services) => services.AddDirectoryBrowser();

    public void Configure(IApplicationBuilder app)
    {
        app.UseDirectoryBrowser();
    }
}

sealed class OptionsStartup
{
    public void ConfigureServices(IServiceCollection services) => services.AddDirectoryBrowser();

    public void Configure(IApplicationBuilder app)
    {
        app.UseDirectoryBrowser(new DirectoryBrowserOptions { RequestPath = "/samples" });
    }
}

sealed class DedicatedDevelopmentStartup
{
    public void ConfigureServices(IServiceCollection services) => services.AddDirectoryBrowser();

    public void Configure(IApplicationBuilder app, IHostEnvironment env)
    {
        if (env.IsDevelopment())
            app.UseDirectoryBrowser();
    }
}
""",
    "core/directory-service-only/Program.cs": """using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDirectoryBrowser();
var app = builder.Build();
app.Run();
""",
    "core/directory-direct/Program.cs": """using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDirectoryBrowser();
WebApplication app = builder.Build();
app.UseDirectoryBrowser();
app.Run();
""",
    "core/directory-fileserver/Program.cs": """using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDirectoryBrowser();
var app = builder.Build();
app.UseFileServer(new FileServerOptions { EnableDirectoryBrowsing = true });
app.Run();
""",
    "core/directory-other-app/Program.cs": """using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
var otherBuilder = WebApplication.CreateBuilder(args);
otherBuilder.Services.AddDirectoryBrowser();
var other = otherBuilder.Build();
other.UseDirectoryBrowser();
app.Run();
""",
    "core/directory-fileserver-override/Program.cs": """using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDirectoryBrowser();
var app = builder.Build();
var options = new FileServerOptions { EnableDirectoryBrowsing = true };
options.EnableDirectoryBrowsing = false;
app.UseFileServer(options);
app.Run();
""",
    "core/directory-fileserver-off/Program.cs": """using Microsoft.AspNetCore.Builder;
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.UseFileServer(new FileServerOptions { EnableDirectoryBrowsing = false });
app.Run();
""",
}

DEVELOPER = {
    "core/exception-direct/Program.cs": """using Microsoft.AspNetCore.Builder;
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.UseDeveloperExceptionPage();
app.Run();
""",
    "core/exception-pipeline/Program.cs": """using Microsoft.AspNetCore.Builder;
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.UseHttpsRedirection();
app.UseDeveloperExceptionPage();
app.Run();
""",
    "core/exception-development/Program.cs": """using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Hosting;
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
if (app.Environment.IsDevelopment())
    app.UseDeveloperExceptionPage();
else
    app.UseExceptionHandler("/Error");
app.Run();
""",
    "core/exception-nondevelopment/Program.cs": """using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Hosting;
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
if (!app.Environment.IsDevelopment())
    app.UseDeveloperExceptionPage();
app.Run();
""",
    "core/exception-unknown-environment/Program.cs": """using System;
using Microsoft.AspNetCore.Builder;
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
if (app.Environment.EnvironmentName == Environment.GetEnvironmentVariable("DIAGNOSTIC_ENV"))
    app.UseDeveloperExceptionPage();
app.Run();
""",
    "core/exception-other-app/Program.cs": """using Microsoft.AspNetCore.Builder;
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
var otherBuilder = WebApplication.CreateBuilder(args);
var other = otherBuilder.Build();
other.UseDeveloperExceptionPage();
app.Run();
""",
    "core/exception-bound-startup/Program.cs": """using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Hosting;

public static class Program
{
    public static void Main(string[] args) =>
        Host.CreateDefaultBuilder(args)
            .ConfigureWebHostDefaults(web => web.UseStartup<Startup>())
            .Build()
            .Run();
}

public sealed class Startup
{
    public void Configure(IApplicationBuilder app, IWebHostEnvironment env)
    {
        if (!env.IsDevelopment())
            app.UseDeveloperExceptionPage();
        else
            app.UseExceptionHandler("/Error");
    }
}
""",
    "core/exception-auto-development/Program.cs": """using Microsoft.AspNetCore.Builder;
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.Run();
""",
    "core/homonym/Helpers.cs": """namespace Fixtures;
sealed class LocalPipeline
{
    public void UseDeveloperExceptionPage() {}
    public void UseDirectoryBrowser() {}
}
sealed class Startup
{
    public void Configure(LocalPipeline app)
    {
        app.UseDeveloperExceptionPage();
        app.UseDirectoryBrowser();
    }
}
""",
}

CONTROLS = {**CLASSIC, **DIRECTORY, **DEVELOPER}
