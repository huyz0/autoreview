"""Bound Java and Kotlin cipher transformation controls, never executed."""

from textwrap import dedent


JAVA = "modules/java/src/main/java/audit/crypto/Transformations.java"
JAVA_STATIC = "modules/java/src/main/java/audit/crypto/StaticFactory.java"
JAVA_PREVIEW = "modules/java/src/main/java/audit/crypto/PreviewFactory.java"
KOTLIN = "modules/kotlin/src/main/kotlin/audit/crypto/Transformations.kt"
KOTLIN_SHADOW = "modules/kotlin/src/main/kotlin/audit/crypto/ShadowedFactory.kt"
KOTLIN_CONSTANT = "modules/kotlin/src/main/kotlin/audit/binding/ConstantBinding.kt"


def source(text):
    return dedent(text).strip() + "\n"


AUTHORED = {
    JAVA: source('''
        package audit.crypto;

        import java.security.GeneralSecurityException;
        import java.security.Provider;
        import java.security.Security;
        import javax.crypto.Cipher;
        import javax.crypto.KeyGenerator;

        final class Transformations {
            private static final String AES = "AES";
            private static final String ECB = "ECB";
            private static final String LEGACY = AES + "/" + ECB + "/PKCS5Padding";
            private static final String AUTHENTICATED = AES + "/GCM/NoPadding";

            static Cipher legacyFormat() throws GeneralSecurityException {
                return Cipher.getInstance("AES"); // control: implicit-provider-default
            }

            static Cipher sunJceFormat() throws GeneralSecurityException {
                return Cipher.getInstance("AES", "SunJCE"); // control: named-stock-provider-default
            }

            static Cipher configuredSunJceFormat() throws GeneralSecurityException {
                return Cipher.getInstance("AES", Security.getProvider("SunJCE")); // control: stock-provider-object-default
            }

            static Cipher selectedProviderFormat(Provider provider) throws GeneralSecurityException {
                return Cipher.getInstance("AES", provider); // control: unknown-provider-default
            }

            static Cipher selectedProviderLegacyFormat(Provider provider) throws GeneralSecurityException {
                return Cipher.getInstance("AES/ECB/NoPadding", provider); // control: explicit-provider-overload-ecb
            }

            static Cipher caseInsensitiveFormat() throws GeneralSecurityException {
                return Cipher.getInstance("aEs/eCb/nOpAdDiNg"); // control: case-insensitive-stock-name
            }

            static Cipher classDefaultFormat() throws GeneralSecurityException {
                return Cipher.getInstance(AES); // control: constant-field-default
            }

            static Cipher localDefaultFormat() throws GeneralSecurityException {
                final String mode = "AES";
                return Cipher.getInstance(mode); // control: constant-local-default
            }

            static Cipher classLegacyFormat() throws GeneralSecurityException {
                return Cipher.getInstance(LEGACY); // control: constant-field-concat-ecb
            }

            static Cipher inlineLegacyFormat() throws GeneralSecurityException {
                return Cipher.getInstance("AES/" + "ECB/NoPadding"); // control: inline-constant-concat-ecb
            }

            static Cipher classAuthenticatedFormat() throws GeneralSecurityException {
                return Cipher.getInstance(AUTHENTICATED); // control: constant-field-concat-gcm
            }

            static Cipher authenticatedFormat() throws GeneralSecurityException {
                return Cipher.getInstance("AES/GCM/NoPadding"); // control: explicit-gcm
            }

            static Cipher envelopeFormat() throws GeneralSecurityException {
                return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // control: rsa-ecb-placeholder
            }

            static Cipher configuredFormat(String configured) throws GeneralSecurityException {
                String selected = "AES/ECB/NoPadding";
                selected = configured;
                return Cipher.getInstance(selected); // control: reassigned-transformation-unknown
            }

            static Cipher overriddenConstantName(String LEGACY) throws GeneralSecurityException {
                return Cipher.getInstance(LEGACY); // control: parameter-shadows-constant-field
            }

            static Cipher invalidFormat() throws GeneralSecurityException {
                return Cipher.getInstance("AES/ECB"); // control: incomplete-transformation
            }

            static KeyGenerator keyFactory() throws GeneralSecurityException {
                return KeyGenerator.getInstance("AES"); // control: different-stock-factory
            }
        }
        '''),
    JAVA_STATIC: source('''
        package audit.crypto;

        import java.security.GeneralSecurityException;
        import javax.crypto.Cipher;
        import static javax.crypto.Cipher.getInstance;

        final class StaticFactory {
            static Cipher importedFactory() throws GeneralSecurityException {
                return getInstance("AES/ECB/NoPadding"); // control: bound-static-import
            }
        }
        '''),
    JAVA_PREVIEW: source('''
        package audit.crypto;

        import javax.crypto.Cipher;

        final class PreviewFactory {
            static String preview(FormatPreview Cipher) {
                return Cipher.getInstance("AES/ECB/NoPadding"); // control: receiver-shadowed-by-local-preview
            }

            static final class FormatPreview {
                String getInstance(String label) { return label; }
            }
        }
        '''),
    KOTLIN: source('''
        package audit.crypto

        import java.security.Provider
        import javax.crypto.Cipher as Crypto

        private const val ALGORITHM = "AES"
        private const val LEGACY = ALGORITHM + "/ECB/NoPadding"
        private const val AUTHENTICATED = ALGORITHM + "/GCM/NoPadding"

        fun explicitLegacy(): Crypto =
            Crypto.getInstance("AES/ECB/NoPadding") // control: kotlin-alias-explicit-ecb

        fun namedProvider(): Crypto =
            Crypto.getInstance("AES/ECB/PKCS5Padding", "SunJCE") // control: kotlin-provider-name-overload-ecb

        fun providerObject(provider: Provider): Crypto =
            Crypto.getInstance("AES/ECB/NoPadding", provider) // control: kotlin-provider-object-overload-ecb

        fun constantLegacy(): Crypto =
            Crypto.getInstance(LEGACY) // control: kotlin-constant-property-ecb

        fun constantAuthenticated(): Crypto =
            Crypto.getInstance(AUTHENTICATED) // control: kotlin-constant-property-gcm

        fun defaultMode(): Crypto =
            Crypto.getInstance("AES") // control: kotlin-default-outside-pinned-ecb-scope

        fun configured(mode: String): Crypto =
            Crypto.getInstance("AES/$mode/NoPadding") // control: kotlin-runtime-template

        fun callsGetter(config: TransformConfig): Crypto =
            Crypto.getInstance(config.transformation) // control: kotlin-runtime-getter

        class TransformConfig(private val current: String) {
            val transformation: String
                get() = current
        }
        '''),
    KOTLIN_SHADOW: source('''
        package audit.preview

        import javax.crypto.Cipher as Crypto

        fun bound(): Crypto =
            Crypto.getInstance("AES/ECB/NoPadding") // control: kotlin-import-in-unshadowed-scope

        fun preview(Crypto: FormatPreview): String =
            Crypto.getInstance("AES/ECB/NoPadding") // control: kotlin-preview-parameter-shadows-import

        class FormatPreview {
            fun getInstance(label: String): String = label
        }
        '''),
}


CONSTANT_BINDINGS = {
    KOTLIN_CONSTANT: source('''
        package audit.binding

        import javax.crypto.Cipher as Crypto

        private const val LEGACY: String = "AES/ECB/NoPadding"
        private const val SHADOWED = "AES/ECB/NoPadding"

        fun bound(): Crypto =
            Crypto.getInstance((LEGACY)) // control: typed-parenthesized-constant

        fun shadowed(SHADOWED: String): Crypto =
            Crypto.getInstance(SHADOWED) // control: parameter-shadows-file-constant

        fun ExternalFormat.extension(): Crypto =
            Crypto.getInstance(LEGACY) // control: extension-receiver-shadows-file-constant

        fun selected(current: ExternalFormat): Crypto = with(current) {
            Crypto.getInstance(LEGACY) // control: lambda-receiver-shadows-file-constant
        }
        '''),
    "modules/kotlin/src/main/kotlin/audit/binding/ExternalFormat.kt": source('''
        package audit.binding

        class ExternalFormat(val LEGACY: String)
        '''),
}
