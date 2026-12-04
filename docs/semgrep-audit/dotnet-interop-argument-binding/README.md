# Typed C# interop arguments

This source-only replay covers `correctness-regioninfo-interop` and `correctness-sslcertificatetrust-handshake-no-trust` at Semgrep pin `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. The archived AutoReview CLI comes from `feeafc82f4342e6e2a0e2f8ef70da1bc3dbc4bb2`. The runner verifies the CLI digest, the exact synthetic Git base and head, fixture hashes, and the two matching native IDs. Both cases extend the earlier [API correctness replay](../dotnet-api-correctness/) with typed argument roles and exact statement controls. No C# was built or executed.

| Rule | Pin anchors | Raw native | Stock-bound native |
| --- | --- | --- | --- |
| `correctness-regioninfo-interop` | Positive 19, clean 21 | Quiet | 21 with the `System.IO` and `System.IO.Pipes` imports restored |
| `correctness-sslcertificatetrust-handshake-no-trust` | Positives 4, 9, 19, 24. Clean 14, 29. | Quiet | 6, 11, 21 and 26 with stock imports, typed trust arguments and valid named syntax |

The raw files are byte-exact. The separate TLS bound copy replaces `sendTrustInHandshake=true` with valid C# named-argument syntax and declares the collection and store parameters. The pinned TLS autofix keeps the positive markers but changes the corresponding flag values to `false`. Its raw and bound variants are quiet. [Pinned RegionInfo rule and source](https://github.com/semgrep/semgrep-rules/tree/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/csharp/lang/correctness/regioninfo) · [Pinned TLS rule, source and fix](https://github.com/semgrep/semgrep-rules/tree/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/csharp/lang/correctness/sslcertificatetrust) · [C# named arguments](https://learn.microsoft.com/en-us/dotnet/csharp/programming-guide/classes-and-structs/named-and-optional-arguments)

## RegionInfo and the actual StreamWriter overload

| `RegionChannel.cs` lines | Archived native | Typed proof |
| --- | --- | --- |
| 17 and 19 | 17 only | The stream constructor sends the object through a bound pipe. The reordered call also passes that pipe to the actual `stream` parameter, with `leaveOpen` supplied first. |
| 27 and 28 | Quiet | `RegionInfo.Name` and `ToString()` return strings that reach supported async overloads. The synchronous object form cannot be transferred mechanically to async methods since they have no object overload. |
| 36 and 91 | Quiet | `us` is a case-insensitive spelling of the US region. The documented neutral culture example `en` fails stock `RegionInfo` construction. Casing alone is insufficient to distinguish them. |
| 44 | Quiet | Explicit stock declaration types ground target-typed `new` for the region, pipe and writer. |
| 52 and 53 | Quiet | The caller explicitly sends either a full culture name or an ISO region code to the appropriate protocol. |
| 60 and 73 | Quiet | The named `path` overload writes locally. The reassigned writer points to a memory buffer. |
| 83 | Quiet | A lexically bound local `const string` supplies the same short code as the direct constructor call. |

The next bounded step can resolve the `stream` and `value` roles at 19, the exact async string output at 27 and 28, and the constant input at 83. Keep the earlier same-object and no-reassignment checks. Target-typed constructors at 44 are a separate typed initializer extension. A case-normalized code at 36 needs a known supported region, particularly in the presence of ambiguous or neutral culture names. Globalization mode, provider data and the receiver's protocol still determine effective behavior. [RegionInfo constructors](https://learn.microsoft.com/en-us/dotnet/api/system.globalization.regioninfo.-ctor?view=net-9.0) · [StreamWriter constructors](https://learn.microsoft.com/en-us/dotnet/api/system.io.streamwriter.-ctor?view=net-9.0) · [WriteAsync overloads](https://learn.microsoft.com/en-us/dotnet/api/system.io.streamwriter.writeasync?view=net-9.0) · [WriteLineAsync overloads](https://learn.microsoft.com/en-us/dotnet/api/system.io.streamwriter.writelineasync?view=net-9.0)

## TLS trust advertisement requests

`TrustRequests.cs:13` reports the reordered, explicitly named true flag on the bound collection factory. The archived CLI leaves the same-owner true constant field at 18 and the local true constant at 24 quiet. A typed constant resolver can map those literals to the already-bound `sendTrustInHandshake` role. The false constant at 29, shadowing parameter at 34, omitted false default at 39 and local lookalike at 50 remain quiet. The assignment expression at 45 mutates a variable and passes its result positionally. It stays outside a literal and constant-only matcher. [C# const](https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/keywords/const) · [C# assignment operators](https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/operators/assignment-operator)

The native rule proves an advertisement request. Actual advertisement and API availability depend on the trust source, runtime and operating system. Microsoft documents different support for a collection and a store, plus Windows store and Schannel requirements. The fixture does not assign the resulting policy to a listener or produce a handshake. [Collection factory contract](https://learn.microsoft.com/en-us/dotnet/api/system.net.security.sslcertificatetrust.createforx509collection?view=net-9.0) · [Store factory contract](https://learn.microsoft.com/en-us/dotnet/api/system.net.security.sslcertificatetrust.createforx509store?view=net-9.0)

## StreamWriter candidate

The candidate binds the stock stream constructor by parameter name and position, then retains the existing writer and pipe binding checks. It adds exact RegionInfo findings at 19, 27 and 28. The async calls require a bound RegionInfo string property or zero-argument `ToString` result. The prior synchronous and TLS findings retain their anchors. The replay also verifies the related RegionInfo and pipe locations for all three added writes. Target-typed creation, case-normalized region names and C# constant evaluation remain future proof requirements.

## Replay

The raw, stock-bound and authored runs produced 0, 5 and 2 exact findings respectively. All runs had zero coverage skips. The authored phase records 20 controls. Its expected typed-role anchors describe fixture evidence for future verification.

~~~sh
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 45 -- \
  python3 docs/semgrep-audit/dotnet-interop-argument-binding/replay.py \
    /workspace/audit-runtime/verified-clis/c-openai-feeafc82 \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/dotnet-interop-argument-binding/baseline.json
~~~

To verify the StreamWriter candidate, pass the test-built CLI and its full source SHA with `--candidate-commit`, and emit a separate receipt.
