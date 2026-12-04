"""Authored digest encoding controls for static checks only."""

from textwrap import dedent, indent


def body(text):
    return dedent(text).strip() + "\n"


DIGEST = 'var bytes = MessageDigest.getInstance("SHA-256").digest(payload);\n'
BUILDER = 'var output = new StringBuilder();\n'
RETURN = 'return output.toString();\n'


def method(name, statements, *, prefix=DIGEST, arguments="byte[] payload"):
    return (f"    String {name}({arguments}) throws NoSuchAlgorithmException {{\n"
            + indent(prefix + statements, "        ") + "    }\n")


def joined(name, expression, label, *, loop="for (byte b : bytes) ",
           before="", builder=BUILDER, arguments="byte[] payload"):
    return method(name, before + builder + loop + "output.append(" + expression
                  + "); // control: " + label + "\n" + RETURN, arguments=arguments)


ENCODING = '''package audit.encoding;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.StringJoiner;

final class DigestText {
''' + "\n".join((
    joined("masked", "Integer.toHexString(b & 0xff)", "masked-variable-width"),
    joined("signed", "Integer.toHexString(b)", "signed-widening-produces-eight-digits"),
    joined("commuted", "java.lang.Integer.toHexString((255 & b))", "qualified-commuted-mask"),
    joined("unsignedByte", "Integer.toHexString(Byte.toUnsignedInt(b))", "bound-unsigned-byte-equivalent"),
    joined("unsignedRadix", "Integer.toUnsignedString(b & 0xff, 16)", "bound-unsigned-radix-16-equivalent"),
    joined("arrayAlias", "Integer.toHexString(b & 0xff)", "stable-digest-array-alias",
           before="final byte[] digestBytes = bytes;\n", loop="for (byte b : digestBytes) "),
    joined("sizedBuilder", "Integer.toHexString(b & 0xff)", "builder-capacity-does-not-pad-output",
           builder="var output = new StringBuilder(bytes.length * 2);\n"),
    joined("formatByte", 'String.format("%02x", b)', "boxed-byte-fixed-width"),
    joined("formatMasked", 'String.format("%02x", b & 0xff)', "masked-int-fixed-width"),
    joined("formatInt", 'String.format("%02x", (int) b)', "formatter-width-is-minimum-for-signed-int"),
    joined("sentinel", "Integer.toHexString((b & 0xff) | 0x100).substring(1)",
           "sentinel-nibble-then-substring-is-fixed-width"),
    joined("unrelatedBytes", "Integer.toHexString(b & 0xff)", "unrelated-array-does-not-reach-digest-output",
           loop="for (byte b : unrelated) ", arguments="byte[] payload, byte[] unrelated"),
    method("localUnsigned", BUILDER + body('''
        for (byte b : bytes) {
            final int value = b & 0xff;
            output.append(Integer.toHexString(value)); // control: stable-loop-local-mask-equivalent
        }
    ''') + RETURN),
    method("indexed", BUILDER + body('''
        for (int i = 0; i < bytes.length; ++i) {
            output.append(Integer.toHexString(bytes[i] & 255)); // control: same-bounded-digest-index
        }
    ''') + RETURN),
    method("manualPadding", BUILDER + body('''
        for (byte b : bytes) {
            if ((b & 0xff) < 16) output.append('0');
            output.append(Integer.toHexString(b & 0xff)); // control: direct-nibble-padding
        }
    ''') + RETURN),
    method("hexFormat", 'return HexFormat.of().formatHex(bytes); // control: whole-array-fixed-width\n'),
    method("delimitedSummary", body('''
        var output = new StringJoiner(":");
        for (byte b : bytes) output.add(Integer.toHexString(b & 0xff)); // control: delimited-unambiguous-byte-tokens
        return output.toString();
    ''')),
    method("standalonePreview", body('''
        return Integer.toHexString(bytes[0] & 0xff); // control: single-byte-preview-no-concatenation
    ''')),
    method("filteredSummary", BUILDER + body('''
        for (byte b : bytes) {
            int value = b & 0xff;
            if (value < 16) continue;
            output.append(Integer.toHexString(value)); // control: bounded-two-digit-diagnostic-subset
        }
    ''') + RETURN),
)) + "}\n"

SHADOW = body('''
    package audit.preview;

    import java.security.MessageDigest;
    import java.security.NoSuchAlgorithmException;
    import java.util.HexFormat;

    final class Preview {
        static final class Integer {
            static String toHexString(int value) {
                return HexFormat.of().toHexDigits((byte) value);
            }
        }

        String text(byte[] payload) throws NoSuchAlgorithmException {
            var bytes = MessageDigest.getInstance("SHA-256").digest(payload);
            var out = new StringBuilder();
            for (byte b : bytes) out.append(Integer.toHexString(b & 0xff)); // control: local-homonym-has-fixed-width
            return out.toString();
        }
    }
''')

FILES = {
    "controls/audit/encoding/DigestText.java": ENCODING,
    "controls/audit/preview/Preview.java": SHADOW,
}
