# JCA cipher transformation binding

This fixture-only comparison uses Semgrep pin `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2` and the archived test-built CLI from `734771a886cc141dc84ccac5d4f0ee25d8a58fad`. The runner records each definition and source hash, checks the CLI digest, and verifies the committed synthetic base and head. The authored controls use source-level factory calls. No JVM code, provider setup, encryption, or fixture application ran.

| Pinned rule | Pinned positive lines | Exact raw native hits | Exact import-bound native hits |
| --- | --- | --- | --- |
| Java `use-of-default-aes` | 12, 15, 18, 32, 35, 38 | `java-cipher-default-aes-mode` at 18 and 38 | The raw fixture already has its original imports. The same 18 and 38 report. |
| Java `use-of-aes-ecb` | 4, 9 | Quiet | `java-cipher-ecb-mode` at 5 and 10 |
| Java `ecb-cipher` | 5 | Quiet | `java-cipher-ecb-mode` at 6 |
| Kotlin `ecb-cipher` | 5, 12 | Quiet | `java-cipher-ecb-mode` at 6 and 13 |

The three ECB fixtures are each replayed a second time with one stock `javax.crypto.Cipher` import prepended. This leaves their original bodies intact and shifts every call by one line. Their pinned clean anchors stay quiet. The Java default-AES pin contains unqualified and partially qualified owner spellings beside actual fully qualified calls. Importing a package does not import its subpackages in Java. The bound replay demonstrates JCA ownership and does not imply the pinned examples are complete buildable applications. [Pinned Java files](https://github.com/semgrep/semgrep-rules/tree/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/java/lang/security/audit/crypto) · [Pinned Kotlin files](https://github.com/semgrep/semgrep-rules/tree/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2/kotlin/lang/security) · [Java name imports, JLS §7.5](https://docs.oracle.com/javase/specs/jls/se25/html/jls-7.html#jls-7.5)

## Authored factory controls

| Control | Exact archived result | Native proof |
| --- | --- | --- |
| Java `Transformations.java` at 16, 20, 24 and 28 | Default AES at all four | Algorithm-only transformation delegates mode and padding to the selected provider. A known unmodified SunJCE has ECB and PKCS5Padding defaults. |
| Java `Transformations.java` at 32 and 36 | Explicit ECB at both | Stock provider-object overload and case-insensitive transformation names. |
| Java `Transformations.java` at 40, 45, 49 and 53 | Quiet | Same-class constant field, final local constant, field concatenation and inline concatenation produce exact transformation names. |
| Java `StaticFactory.java` at 9 | Quiet | An exact single static import binds the unqualified call to the JCA factory. |
| Java `Transformations.java` at 57, 61, 65, 71, 75, 79 and 83 | Quiet | Resolved GCM, RSA OAEP provider spelling, reassigned runtime value, parameter shadowing, incomplete transformation and a key factory. |
| Java `PreviewFactory.java` at 7 | Quiet | A parameter named `Cipher` resolves to an application formatter. |
| Kotlin `Transformations.kt` at 11, 14 and 17 | Explicit ECB at all three | A stock import alias binds calls with no provider, a provider name, or a typed provider object. |
| Kotlin `Transformations.kt` at 20, 23, 26, 29 and 32 | Quiet | Same-file `const val` resolves ECB or GCM. Bare AES lies outside the pinned Kotlin ECB rule. A runtime template and getter have unknown values. |
| Kotlin `ShadowedFactory.kt` at 6 and 9 | Quiet | The alias binds to JCA in the first function, while a function parameter shadows it in the second. Current file-wide shadow suppression also hides the first call. |

Java bare AES warnings should retain their existing provider-dependent wording. A runtime provider object leaves its implementation unknown, even when the transformation is known. An explicit ECB segment on a supported symmetric algorithm establishes the requested mode. RSA OAEP uses a provider transformation spelling whose ECB segment is distinct from symmetric ECB. A factory site alone does not prove that an application initialized or used the cipher. [Cipher API and overloads](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/javax/crypto/Cipher.html) · [JDK provider defaults](https://docs.oracle.com/en/java/javase/25/security/oracle-providers.html) · [OpenJDK 25 SunJCE AES implementation](https://github.com/openjdk/jdk/blob/jdk-25%2B36/src/java.base/share/classes/com/sun/crypto/provider/AESCipher.java) · [Java Security Standard Algorithm Names](https://docs.oracle.com/en/java/javase/25/docs/specs/security/standard-names.html)

One bounded extension can resolve same-owner Java string constants and Kotlin same-file `const val` strings, accepting plain literals and pure string concatenation only after verifying lexical identity. Reuse the current transformation classifier with that value. Java static-import matching needs unambiguous member ownership, and Kotlin qualification needs scope-specific binding. These are separate improvements from constant evaluation. The candidate anchors record all three proof categories. Provider preference configuration, runtime operands, competing named members and general string evaluation remain contextual. [Java constant expressions, JLS §15.29](https://docs.oracle.com/javase/specs/jls/se25/html/jls-15.html#jls-15.29) · [Kotlin compile-time constants](https://kotlinlang.org/docs/properties.html#compile-time-constants)

## Constant-resolution candidate

The candidate reuses the stock factory binding and classifier. It expects Java default-AES hits at 40 and 45 and Java explicit ECB at 49 and 53. Kotlin gains explicit ECB at 20. A supplemental fixture expects one finding at `ConstantBinding.kt:9`, where a parenthesized expression names a typed top-level constant. The matching parameter, extension receiver and lambda receiver remain quiet. The supplemental controls produce no exact findings on the archived CLI.

Java resolution accepts earlier final locals and same-class static final string fields. Kotlin resolves unambiguous top-level `const val` initializers inside ordinary top-level functions. The call shapes at `StaticFactory.java:9` and `ShadowedFactory.kt:6` still require separate binding work. Direct factory behavior and the provider-dependent default-AES wording remain intact.

## Replay

The three static runs had zero coverage skips. Raw, import-bound and authored phases respectively had 2, 7 and 9 exact native hits. Every reported hit and unrelated finding is recorded in `baseline.json`.

~~~sh
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 45 -- \
  python3 docs/semgrep-audit/jca-transformation-binding/replay.py \
    /workspace/audit-runtime/verified-clis/apex-jsp-734771a8 \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/jca-transformation-binding/baseline.json
~~~

Pass the test-built candidate CLI and `--candidate-commit <full-sha>` to verify the constant-resolution expectations and emit a separate receipt. The same runner accepts `--check-constant-controls` with the archived CLI to replay the supplemental baseline controls.
