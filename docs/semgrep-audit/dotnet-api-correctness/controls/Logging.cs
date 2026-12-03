using Microsoft.Extensions.Logging;

namespace Audit.Controls;

public sealed class Logging
{
    public static void Write(ILogger<Logging> output, Serilog.ILogger journal, NLog.Logger sink, int count)
    {
        LoggerExtensions.LogWarning(output, $"Read {count} items"); // baseline-logging
        output.LogInformation($"Read {count} items"); // proposed-logging
        output.LogWarning(message: $"Read {count} items"); // proposed-logging
        journal.Information($"Read {count} items"); // proposed-logging
        sink.Info($"Read {count} items"); // proposed-logging

        output.LogInformation("Read {ItemCount} items", count);
        journal.Information("Read {ItemCount} items", count);
        sink.Info("Read {ItemCount} items", count);
        LoggerExtensions.LogWarning(output, "Read {ItemCount} items", $"Current count is {count}");
        const string label = "invoices";
        LoggerExtensions.LogWarning(output, $"Reading {label}");
        var localSink = new LiteralSink();
        localSink.LogInformation($"Read {count} items");
    }

    private sealed class LiteralSink
    {
        public void LogInformation(string renderedText)
        {
            System.Console.WriteLine(renderedText);
        }
    }
}
