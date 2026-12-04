# .NET certificate private-key API compatibility

The pinned Semgrep `X509Certificate2-privkey` rule marks reads at 19 and 30. The exact fixture lacks the `System.Security.Cryptography.X509Certificates` import and stays quiet in AutoReview. A distinct replay prepends the stock X.509 and System imports. The unchanged body reports `csharp-x509certificate2-obsolete-private-key` at 21 and 32. There are no annotated clean lines in the pin. The bound copy verifies stock type ownership at both member accesses. It retains the upstream UI and store selection code as source evidence. [Pinned rule and fixture](https://github.com/semgrep/semgrep-rules/tree/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/csharp/lang/security/cryptography)

The archived test-built CLI at `3d4318cdbb33d37b2dfc8f23873d6dde050c5e8f` produced four exact authored hits across 20 controls. The runner verifies the CLI digest, source hashes, exact committed snapshot and low finding severity. All static runs produced zero coverage skips and no adjacent `csharp-httpclient-certificate-subject-only-validation` findings. No code was built or run and the fixtures use no certificate contents.

## Receiver binding and runtime behavior

| Authored control | Exact archive result | Bounded proof |
| --- | --- | --- |
| Modern direct getter and setter | 10 and 13 | An explicit stock certificate parameter binds both property accesses. |
| Modern explicit cast | 16 quiet | The cast target is stock `X509Certificate2`; a successful cast produces the property receiver's static type. |
| Modern array, stock collection and nullable array indexing | 19, 22 and 25 quiet | Direct scalar indexing binds a stock element type, including the nullable element used with `?.`. |
| Modern inferred local and reassigned local | 30 and 37 quiet | The initializer supplies the local's static type. A later assignment from another certificate leaves that type intact. |
| Modern explicit and inferred foreach | 44 only | The explicit loop variable resolves now. Inferred access at 54 needs the known stock enumerator element type. |
| Modern metadata names, replacement APIs and dynamic receiver | 61, 64, 67, 70, 73 and 76 quiet | The name expressions do not read the key. The other calls use the algorithm-specific API or create a copy. The dynamic receiver's type is unresolved statically. |
| Modern array metadata | 79 quiet | `Length` belongs to the array and accesses no certificate key. |
| Legacy direct setter | 10 | Stock ownership is proved. The project targets .NET Framework 4.8, whose setter semantics differ. |
| Application homonyms | 11 and 14 quiet | The cast and array index access an application type named `X509Certificate2`, whose same-name property produces a preview label. |

.NET 6 marks the stock property obsolete with SYSLIB0028. In .NET 8 the getter supports RSA and DSA and can reject other algorithms. The setter always throws `PlatformNotSupportedException`, even when a certificate is eligible to receive a new key. .NET Framework exposes older provider-specific setter behavior. Whether replacing a key leaves provider-managed material on disk depends on that legacy runtime and key provider. Finding a property access does not establish that a private key exists, that a setter succeeded, or that it created a disk artifact. [SYSLIB0028](https://learn.microsoft.com/en-us/dotnet/fundamentals/syslib-diagnostics/syslib0028) · [.NET 8 implementation](https://github.com/dotnet/runtime/blob/v8.0.0/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/X509Certificate2.cs) · [.NET unsupported APIs](https://learn.microsoft.com/en-us/dotnet/core/compatibility/unsupported-apis) · [Property and legacy remarks](https://learn.microsoft.com/dotnet/api/system.security.cryptography.x509certificates.x509certificate2.privatekey)

The first bounded extension can resolve a stock cast target, exact stock certificate arrays and the stock collection's scalar indexer, including direct null-conditional member access. It can preserve the existing `nameof` exclusion and keep dynamic and application lookalikes quiet. The candidate asserts modern additions at 16, 19, 22 and 25, with earlier findings and severity preserved. Inferred locals, foreach inference, project-aware runtime wording and caller-specific key lifetime are separate proof opportunities. [Stock collection implementation](https://github.com/dotnet/runtime/blob/v8.0.0/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/X509Certificate2Collection.cs) · [C# member and element access](https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/operators/member-access-operators) · [C# nameof expression](https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/operators/nameof)

## Replay

~~~sh
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 45 -- \
  python3 docs/semgrep-audit/dotnet-certificate-key-compat/replay.py \
    /workspace/audit-runtime/verified-clis/kube-django-c-guard-focused-3d4318cd \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/dotnet-certificate-key-compat/baseline.json
~~~

Pass a test-built candidate CLI and its full source SHA using `--candidate-commit` to assert the four added anchors and produce a separate receipt.
