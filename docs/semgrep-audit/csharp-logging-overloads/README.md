# C# structured logging overloads

This audit starts at 0de360f4d1dfd4944232a13b7468ef44e3efd4df and replays the archived AutoReview executable from 8907ac6244a424b12628b6ee2db5d8cb556243d1. The C# framework analyzer and C# built-in rule trees are identical between those commits. The replay selects csharp-logger-interpolated-message, pins the archive SHA-256, and stages unmodified upstream bytes plus five independent authored C# projects. It performs static source analysis without building or running the projects.

| Pinned evidence | Result |
| --- | --- |
| Definition | csharp/lang/best-practice/structured-logging.yaml at a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2 |
| Raw fixture | pins/Program.cs with marked positives at 18, 37, 53 and 59 and marked clean calls at 15, 34, 50 and 68 |
| Exact current native hit | csharp-logger-interpolated-message at 37, with factory and message evidence at 23 and 37 |
| Remaining raw scope | The untyped Serilog configuration chain and NLog fluent setup and alias still need source-level ownership proof. |

## Message slot contract

Microsoft LoggerExtensions exposes four warning overload families. The message follows the logger receiver in the simplest static overload. It follows one typed EventId or Exception for the next two overloads, and both typed values for the last overload. The extension-call syntax omits the receiver from the argument list. An int can implicitly become EventId, and an explicitly typed null can bind the Exception parameter. The named message parameter already identifies the right slot without inferring argument positions. [Microsoft .NET 8 LoggerExtensions source](https://raw.githubusercontent.com/dotnet/runtime/v8.0.0/src/libraries/Microsoft.Extensions.Logging.Abstractions/src/LoggerExtensions.cs) · [EventId conversion source](https://raw.githubusercontent.com/dotnet/runtime/v8.0.0/src/libraries/Microsoft.Extensions.Logging.Abstractions/src/EventId.cs)

Serilog 4.2.0 and NLog 6.0.0 expose exception-first message overloads. The Serilog parameter is messageTemplate, while NLog calls it message. Both still carry a separate exception and separate template arguments. Producing the complete message before the call loses the corresponding template fields. A constant template can also accept an interpolated string as a single named field value, which preserves that field. [Serilog ILogger source](https://raw.githubusercontent.com/serilog/serilog/v4.2.0/src/Serilog/ILogger.cs) · [NLog Warn overloads](https://nlog-project.org/documentation/v6.0.0/html/Overload_NLog_Logger_Warn.htm) · [Microsoft CA2254](https://learn.microsoft.com/en-us/dotnet/fundamentals/code-analysis/quality-rules/ca2254)

A runtime IsEnabled guard changes when a call runs. It preserves the distinction between a template and an already rendered string. A constant interpolation containing only a constant string has no runtime fields to retain. The partial LoggerMessage method binds a structured property through its attribute and typed parameter. The generic ILogger.Log entry takes a state value and a formatting delegate. Both have contracts distinct from the LoggerExtensions message overload. [Microsoft log source generation](https://learn.microsoft.com/en-us/dotnet/core/extensions/logger-message-generator) · [ILogger.Log API](https://learn.microsoft.com/en-us/dotnet/api/microsoft.extensions.logging.ilogger.log)

## Authored controls and exact behavior

| Source | Current native findings | Proved additional message-slot cases | Clean or outside the template rule |
| --- | --- | --- | --- |
| microsoft/ImportWorker.cs | 10, 15, 19 | 11 exception, 12 event ID, 13 both, 14 static both, 16 integer event ID, 17 typed null exception | 21–24 constant templates, 26 constant interpolation, 27 source-generated message, 29 generic state formatter |
| serilog/ImportWorker.cs | 10, 13 | 11 instance exception, 12 static exception | 14–15 constant template and separate rendered field |
| nlog/ImportWorker.cs | 9 | 10 instance exception | 11–12 constant template and separate rendered field |
| preview/PreviewLog.cs | None | None | 20 calls a project-owned interpolated-string handler |
| shadow/PreviewWorker.cs | None | None | 13 calls the closer project-owned extension even though the receiver is a stock ILogger |

The preview logger's parameter is an interpolated-string handler, so the compiler binds AppendLiteral and AppendFormatted. The shadow control resolves a project-owned same-namespace extension that returns its string input. Both retain the method spelling without the stock template API. [C# interpolated-string handlers](https://learn.microsoft.com/en-us/dotnet/csharp/advanced-topics/performance/interpolated-string-handler) · [C# extension method binding](https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/language-specification/expressions#128104-extension-method-invocations)

The existing rule fixes a default message position per API and prefers an explicit named message. The smallest extension can preserve receiver and interpolation proof while classifying a prefix composed of bound EventId and Exception slots. Directly typed parameters, explicit supported casts, and the documented int conversion give deterministic cases. Ambiguous types, other providers' configuration chains, interpolated-string aliases and custom overloads require their own binding proof.

The two archived replays were byte-identical across the raw pin and 28 authored anchors in 3.144 seconds. Both recorded zero coverage skips, and the supervisor recorded zero adopted children with PID 1's zombie count stable at 41. The receipt preserves fixture hashes, exact findings and related locations.

~~~bash
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 90 -- \
  python3 docs/semgrep-audit/csharp-logging-overloads/replay.py \
    /workspace/audit-runtime/verified-clis/permissions-go-azure-8907ac62 \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/csharp-logging-overloads/baseline.json
~~~
