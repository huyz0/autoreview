"""Application logging controls for static template and overload binding."""

from textwrap import dedent


def source(text):
    return dedent(text).strip() + "\n"


MICROSOFT = source('''
    using System;
    using Microsoft.Extensions.Logging;

    namespace Audit.MicrosoftLogging;

    public sealed class ImportWorker
    {
        public void Warn(ILogger<ImportWorker> log, EventId eventId, Exception error, int itemCount)
        {
            log.LogWarning($"Read {itemCount} items"); // control: microsoft-direct-positional-template
            log.LogWarning(error, $"Read {itemCount} items"); // control: microsoft-exception-before-template
            log.LogWarning(eventId, $"Read {itemCount} items"); // control: microsoft-event-id-before-template
            log.LogWarning(eventId, error, $"Read {itemCount} items"); // control: microsoft-event-id-exception-before-template
            LoggerExtensions.LogWarning(log, eventId, error, $"Read {itemCount} items"); // control: microsoft-static-event-id-exception-before-template
            log.LogWarning(message: $"Read {itemCount} items", exception: error, eventId: eventId); // control: microsoft-reordered-named-template
            log.LogWarning(17, error, $"Read {itemCount} items"); // control: microsoft-int-converts-to-event-id
            log.LogWarning((Exception?)null, $"Read {itemCount} items"); // control: microsoft-typed-null-exception
            if (log.IsEnabled(LogLevel.Warning))
                log.LogWarning($"Read {itemCount} items"); // control: filtering-does-not-preserve-template-fields

            log.LogWarning(eventId, error, "Read {ItemCount} items", itemCount); // control: microsoft-constant-template
            log.LogWarning(error, "Import summary {Summary}", $"Read {itemCount} items"); // control: microsoft-interpolated-argument-preserves-summary
            LoggerExtensions.LogWarning(log, eventId, "Import summary {Summary}", $"Read {itemCount} items"); // control: microsoft-static-interpolated-format-argument
            log.LogWarning(exception: error, message: "Import summary {Summary}", args: new object?[] { $"Read {itemCount} items" }); // control: microsoft-named-interpolated-format-argument
            const string Area = "orders";
            log.LogWarning($"Started {Area} import"); // control: compile-time-interpolation-no-runtime-fields
            CountingEvents.Imported(log, itemCount); // control: generated-logger-message-preserves-field
            log.Log(LogLevel.Warning, eventId, itemCount, error,
                static (state, _) => $"Read {state} items"); // control: generic-logger-formatter-outside-template-overload
        }
    }

    public static partial class CountingEvents
    {
        [LoggerMessage(EventId = 7, Level = LogLevel.Warning, Message = "Read {ItemCount} items")]
        public static partial void Imported(ILogger log, int ItemCount);
    }
''')

SERILOG = source('''
    using System;
    using Serilog;

    namespace Audit.SerilogLogging;

    public sealed class ImportWorker
    {
        public void Warn(ILogger log, Exception error, int itemCount)
        {
            log.Warning($"Read {itemCount} items"); // control: serilog-direct-template
            log.Warning(error, $"Read {itemCount} items"); // control: serilog-exception-before-template
            Log.Warning(error, $"Read {itemCount} items"); // control: serilog-static-exception-before-template
            log.Warning(messageTemplate: $"Read {itemCount} items", exception: error); // control: serilog-reordered-named-template
            log.Warning(error, "Read {ItemCount} items", itemCount); // control: serilog-constant-template
            log.Warning(error, "Import summary {Summary}", $"Read {itemCount} items"); // control: serilog-interpolated-format-argument
        }
    }
''')

NLOG = source('''
    using System;

    namespace Audit.NLogLogging;

    public sealed class ImportWorker
    {
        public void Warn(global::NLog.Logger log, Exception error, int itemCount)
        {
            log.Warn($"Read {itemCount} items"); // control: nlog-direct-template
            log.Warn(error, $"Read {itemCount} items"); // control: nlog-exception-before-template
            log.Warn(error, "Read {ItemCount} items", itemCount); // control: nlog-constant-template
            log.Warn(error, "Import summary {Summary}", $"Read {itemCount} items"); // control: nlog-interpolated-format-argument
        }
    }
''')

PREVIEW = source('''
    using System.Runtime.CompilerServices;

    namespace Audit.Preview;

    [InterpolatedStringHandler]
    public ref struct PreviewFields
    {
        private readonly System.Text.StringBuilder text;
        public PreviewFields(int literalLength, int formattedCount) => text = new(literalLength + formattedCount);
        public void AppendLiteral(string literal) => text.Append(literal);
        public void AppendFormatted<T>(T value) => text.Append(value);
        public override string ToString() => text.ToString();
    }

    public sealed class PreviewLog
    {
        public string LogWarning(PreviewFields warning) => warning.ToString();

        public static string Preview(PreviewLog log, int itemCount) =>
            log.LogWarning($"Read {itemCount} items"); // control: compiler-binds-preview-handler-not-template
    }
''')

SHADOW = source('''
    using Microsoft.Extensions.Logging;

    namespace Audit.Testing;

    public static class PreviewExtensions
    {
        public static string LogWarning(this ILogger logger, string message) => message;
    }

    public sealed class PreviewWorker
    {
        public string Preview(ILogger<PreviewWorker> log, int itemCount) =>
            log.LogWarning($"Read {itemCount} items"); // control: nearer-lexical-extension-owns-rendering
    }
''')

FILES = {
    "microsoft/ImportWorker.cs": MICROSOFT,
    "serilog/ImportWorker.cs": SERILOG,
    "nlog/ImportWorker.cs": NLOG,
    "preview/PreviewLog.cs": PREVIEW,
    "shadow/PreviewWorker.cs": SHADOW,
}


def project(package=None, version=None):
    lines = [
        '<Project Sdk="Microsoft.NET.Sdk">',
        '  <PropertyGroup>',
        '    <TargetFramework>net8.0</TargetFramework>',
        '    <Nullable>enable</Nullable>',
        '  </PropertyGroup>',
    ]
    if package is not None:
        lines.extend([
            '  <ItemGroup>',
            f'    <PackageReference Include="{package}" Version="{version}" />',
            '  </ItemGroup>',
        ])
    return "\n".join(lines + ['</Project>', ''])


PROJECTS = {
    "microsoft/Example.csproj": project("Microsoft.Extensions.Logging.Abstractions", "8.0.0"),
    "serilog/Example.csproj": project("Serilog", "4.2.0"),
    "nlog/Example.csproj": project("NLog", "6.0.0"),
    "preview/Example.csproj": project(),
    "shadow/Example.csproj": project("Microsoft.Extensions.Logging.Abstractions", "8.0.0"),
}
