"""Source-only certificate API compatibility controls with stock and local types."""

from textwrap import dedent


MODERN = "modules/modern/KeyCompatibility.cs"
LEGACY = "modules/legacy/KeyCompatibility.cs"
SAMPLE = "modules/sample/PreviewCertificate.cs"


def source(text):
    return dedent(text).strip() + "\n"


BASE = {
    f"modules/{module}/CertificateFixture.csproj": source(f'''
        <Project Sdk="Microsoft.NET.Sdk">
          <PropertyGroup>
            <TargetFramework>{framework}</TargetFramework>
          </PropertyGroup>
        </Project>
        ''')
    for module, framework in (("modern", "net8.0"), ("legacy", "net48"), ("sample", "net8.0"))
}


AUTHORED = {
    MODERN: source('''
        #nullable enable
        using System.Security.Cryptography;
        using System.Security.Cryptography.X509Certificates;

        namespace Audit.CertificateCompatibility;

        public static class KeyCompatibility
        {
            public static AsymmetricAlgorithm? Direct(X509Certificate2 certificate)
                => certificate.PrivateKey; // control: stock-typed-getter

            public static void AttachInPlace(X509Certificate2 certificate, RSA key)
                => certificate.PrivateKey = key; // control: stock-modern-setter-always-throws

            public static AsymmetricAlgorithm? FromCast(X509Certificate certificate)
                => ((X509Certificate2)certificate).PrivateKey; // control: explicit-stock-cast

            public static AsymmetricAlgorithm? FromArray(X509Certificate2[] certificates, int index)
                => certificates[index].PrivateKey; // control: stock-array-element

            public static AsymmetricAlgorithm? FromCollection(X509Certificate2Collection certificates, int index)
                => certificates[index].PrivateKey; // control: stock-collection-indexer

            public static AsymmetricAlgorithm? FromNullableArray(X509Certificate2?[] certificates, int index)
                => certificates[index]?.PrivateKey; // control: nullable-stock-array-element

            public static AsymmetricAlgorithm? FromInferredAlias(X509Certificate2 certificate)
            {
                var selected = certificate;
                return selected.PrivateKey; // control: inferred-stock-local-type
            }

            public static AsymmetricAlgorithm? FromReassignedAlias(X509Certificate2 certificate, X509Certificate2 replacement)
            {
                var selected = certificate;
                selected = replacement;
                return selected.PrivateKey; // control: reassignment-retains-static-local-type
            }

            public static AsymmetricAlgorithm? FromTypedForeach(X509Certificate2Collection certificates)
            {
                foreach (X509Certificate2 candidate in certificates)
                {
                    return candidate.PrivateKey; // control: explicit-foreach-type
                }

                return null;
            }

            public static AsymmetricAlgorithm? FromInferredForeach(X509Certificate2Collection certificates)
            {
                foreach (var candidate in certificates)
                {
                    return candidate.PrivateKey; // control: stock-collection-enumerator-element
                }

                return null;
            }

            public static string PropertyLabel(X509Certificate2 certificate)
                => nameof(certificate.PrivateKey); // control: nameof-does-not-read

            public static string TypePropertyLabel()
                => nameof(X509Certificate2.PrivateKey); // control: type-qualified-nameof-does-not-read

            public static RSA? GetRsa(X509Certificate2 certificate)
                => certificate.GetRSAPrivateKey(); // control: supported-rsa-getter

            public static ECDsa? GetEcdsa(X509Certificate2 certificate)
                => certificate.GetECDsaPrivateKey(); // control: supported-ecdsa-getter

            public static X509Certificate2 AttachToCopy(X509Certificate2 certificate, RSA key)
                => certificate.CopyWithPrivateKey(key); // control: supported-copy-with-key

            public static object? FromDynamic(dynamic certificate)
                => certificate.PrivateKey; // control: runtime-receiver-type-unknown

            public static object ArrayMetadata(X509Certificate2[] certificates)
                => certificates.Length; // control: unrelated-array-member
        }
        '''),
    LEGACY: source('''
        using System.Security.Cryptography;
        using System.Security.Cryptography.X509Certificates;

        namespace Audit.LegacyCertificateCompatibility
        {
            public static class KeyCompatibility
            {
                public static void AttachInPlace(X509Certificate2 certificate, RSACryptoServiceProvider key)
                {
                    certificate.PrivateKey = key; // control: legacy-provider-specific-setter
                }
            }
        }
        '''),
    SAMPLE: source('''
        namespace Audit.CertificatePreview;

        public sealed class X509Certificate2
        {
            public string PrivateKey => "Preview label";
        }

        public static class Labels
        {
            public static string FromCast(object item)
                => ((X509Certificate2)item).PrivateKey; // control: application-cast-homonym

            public static string FromIndex(X509Certificate2[] items)
                => items[0].PrivateKey; // control: application-array-homonym
        }
        '''),
}
