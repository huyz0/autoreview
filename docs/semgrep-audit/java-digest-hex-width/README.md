# Java digest hexadecimal width

This fixture audit compares the pinned bad-hexa-conversion definition with java-digest-hex-missing-byte-padding. It starts at 87ac4b1d2ef1252ef701271ac368a082c1ad3ec5 and uses archived CLI 008a0168e55fbc85e93e703c3c4690bb72384d80. The built-in Java rule and Java framework analyzer trees are identical between those commits. The pinned source remains byte-for-byte unchanged. The replay uses static analysis of temporary Git snapshots and never runs the Java source.

The upstream definition is java/lang/security/audit/bad-hexa-conversion.yaml at a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2. It marks badHash at line 28 and goodHash at line 15. AutoReview reports the conversion inside badHash at line 34 and attaches the digest call at line 30. The goodHash conversion at line 21 stays quiet for the selected ID. The raw fixture's SHA-1 findings come from the separate java-weak-hash rule.

## Representation contract

A byte promoted to int is sign-extended. Integer.toHexString returns an unsigned 32-bit representation without extra leading zeroes. For signed negative bytes that means eight hexadecimal digits. Masking with 255 or calling Byte.toUnsignedInt restores the range 0 through 255, but still leaves a single digit for values below 16. Concatenating unpadded values loses byte boundaries. For example, two-byte sequences 01 23 and 12 03 both become 123. That is a property of the textual encoding. [JLS widening primitive conversion](https://docs.oracle.com/javase/specs/jls/se21/html/jls-5.html#jls-5.1.2) · [Integer.toHexString](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/Integer.html#toHexString(int)) · [Byte.toUnsignedInt](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/Byte.html#toUnsignedInt(byte))

Formatter width is a minimum. A boxed byte and an int proved to be in 0 through 255 both fit exactly two digits with the zero-padded format. Casting a negative byte to int before formatting allows eight digits despite the same format literal. HexFormat.formatHex on Java 17 or later produces exactly two digits per byte. General signed-int formatting deserves an explicit representation-width check if added beyond the pinned rule. [Formatter integral conversions](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/Formatter.html) · [HexFormat.formatHex](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/HexFormat.html#formatHex(byte%5B%5D))

## Exact authored controls

| DigestText.java line | Observed or expected behavior |
| ---: | --- |
| 12, 19, 26 | Existing native rule reports unpadded masked, sign-extended, and qualified reversed-mask conversion, with digest evidence at 10, 17 and 24. |
| 33, 40 | Bound Byte.toUnsignedInt and Integer.toUnsignedString with radix 16 produce the same variable-width representation. Existing native rule stays quiet. |
| 48, 55 | A stable local array alias and a capacity-only StringBuilder preserve the same unpadded representation. Existing native rule stays quiet. |
| 62, 69 | Boxed byte and safely masked int use two digits. Existing native rule stays quiet. |
| 76 | The cast makes the formatter argument an int, so a negative byte can produce eight digits. Existing native rule stays quiet. |
| 83, 118, 125 | Sentinel then substring, explicit nibble padding and HexFormat maintain fixed-width output. Existing native rule stays quiet. |
| 90 | Conversion uses an unrelated byte array. Existing native rule stays quiet. |
| 99, 108 | Stable loop-local masked value and a bounded indexed read preserve the byte origin. Existing native rule stays quiet. |
| 131, 137, 146 | Delimited byte tokens, a single-byte preview, and a filtered diagnostic subset fall outside the ambiguous whole-digest encoding. Existing native rule stays quiet. |
| Preview.java 17 | The local Integer homonym wraps HexFormat's fixed-width byte overload. Existing native rule stays quiet. |

The existing detector establishes one exact MessageDigest output, a byte enhanced-for loop, a stock zero-argument StringBuilder, one direct append and an immediate return of its text. A first extension can reuse these proven output and control-flow conditions and accept the two stock equivalent conversion calls at lines 33 and 40. Stable alias or index support needs a separate proof that the loop reads the same digest byte and no assignment or call changes the participating values before the append. Formatter width depends on the selected argument type as well as the format string.

Two archived replays completed in 4.117 seconds and produced identical receipts for the raw pin and twenty authored anchors. Both had zero coverage skips. The supervisor recorded zero adopted children and PID 1's zombie count stayed at 40. The receipt retains exact related evidence and incidental diagnostics.

~~~bash
source /workspace/audit-runtime/conformance-env.sh
export PYTHONDONTWRITEBYTECODE=1
python3 /workspace/audit-runtime/supervise.py --timeout 90 -- \
  python3 docs/semgrep-audit/java-digest-hex-width/replay.py \
    /workspace/audit-runtime/verified-clis/java-smtp-session-focused-008a0168 \
    /workspace/semgrep-rules \
    --compare docs/semgrep-audit/java-digest-hex-width/baseline.json
~~~
