"""Typed interop call and transport controls, analyzed as source only."""

from textwrap import dedent


REGION = "controls/pipes/RegionChannel.cs"
TLS = "controls/tls/TrustRequests.cs"


def source(text):
    return dedent(text).strip() + "\n"


AUTHORED = {
    REGION: source('''
        using System;
        using System.Globalization;
        using System.IO;
        using System.IO.Pipes;
        using System.Text;
        using System.Threading.Tasks;

        namespace Audit.RegionProtocol;

        public static class RegionChannel
        {
            public static void SendCultureTag()
            {
                var region = new RegionInfo(name: "US");
                using var transport = new AnonymousPipeServerStream(PipeDirection.Out);
                using var positional = new StreamWriter(transport, Encoding.UTF8, 1024, true);
                positional.WriteLine(value: region); // control: positional-stream
                using var named = new StreamWriter(leaveOpen: true, bufferSize: 1024, encoding: Encoding.UTF8, stream: transport);
                named.WriteLine(value: region); // control: reordered-named-stream
            }

            public static async Task SendCultureTextAsync()
            {
                var region = new RegionInfo("US");
                using var transport = new AnonymousPipeServerStream(PipeDirection.Out);
                using var writer = new StreamWriter(transport);
                await writer.WriteAsync(value: region.Name); // control: asynchronous-string-property
                await writer.WriteLineAsync(region.ToString()); // control: asynchronous-string-method
            }

            public static void SendCaseInsensitiveRegion()
            {
                var region = new RegionInfo("us");
                using var transport = new AnonymousPipeServerStream(PipeDirection.Out);
                using var writer = new StreamWriter(transport);
                writer.WriteLine(region.Name); // control: lowercase-short-region
            }

            public static void SendTargetTypedRegion()
            {
                RegionInfo region = new("US");
                using AnonymousPipeServerStream transport = new(PipeDirection.Out);
                using StreamWriter writer = new(transport);
                writer.WriteLine(region); // control: target-typed-stock-construction
            }

            public static async Task SendExplicitProtocolValuesAsync(CultureInfo culture)
            {
                var region = new RegionInfo("US");
                using var transport = new AnonymousPipeServerStream(PipeDirection.Out);
                using var writer = new StreamWriter(transport);
                await writer.WriteLineAsync(culture.Name); // control: explicit-culture-tag
                await writer.WriteLineAsync(region.TwoLetterISORegionName); // control: deliberate-region-code
            }

            public static void SaveLocalRegion(string filePath)
            {
                var region = new RegionInfo("US");
                using var writer = new StreamWriter(encoding: Encoding.UTF8, path: filePath, append: false);
                writer.WriteLine(value: region); // control: named-path-overload
            }

            public static void BufferRegionLocally()
            {
                var region = new RegionInfo("US");
                using var transport = new AnonymousPipeServerStream(PipeDirection.Out);
                using var memory = new MemoryStream();
                var writer = new StreamWriter(transport, Encoding.UTF8, 1024, true);
                writer.Dispose();
                writer = new StreamWriter(memory);
                using (writer)
                {
                    writer.WriteLine(region.Name); // control: writer-reassigned-to-local-buffer
                }
            }

            public static void SendFixedRegion()
            {
                const string regionCode = "US";
                var region = new RegionInfo(name: regionCode);
                using var transport = new AnonymousPipeServerStream(PipeDirection.Out);
                using var writer = new StreamWriter(transport);
                writer.WriteLine(region.Name); // control: constant-local-region-code
            }

            public static void SendNeutralCulture()
            {
                var region = new RegionInfo("en");
                using var transport = new AnonymousPipeServerStream(PipeDirection.Out);
                using var writer = new StreamWriter(transport);
                writer.WriteLine(region.Name); // control: neutral-culture-rejected-by-region-constructor
            }
        }
        '''),
    TLS: source('''
        using System.Net.Security;
        using System.Security.Cryptography.X509Certificates;

        namespace Audit.CertificatePolicy;

        public static class TrustRequests
        {
            private const bool AdvertiseCollection = true;
            private const bool LocalOnly = false;

            public static SslCertificateTrust Explicit(X509Certificate2Collection selected)
            {
                return SslCertificateTrust.CreateForX509Collection(sendTrustInHandshake: (true), trustList: selected); // control: reordered-named-flag
            }

            public static SslCertificateTrust FromField(X509Certificate2Collection selected)
            {
                return SslCertificateTrust.CreateForX509Collection(selected, AdvertiseCollection); // control: constant-field-flag
            }

            public static SslCertificateTrust FromLocal(X509Store selected)
            {
                const bool advertise = true;
                return SslCertificateTrust.CreateForX509Store(sendTrustInHandshake: advertise, store: selected); // control: constant-local-named-flag
            }

            public static SslCertificateTrust UseLocalTrust(X509Store selected)
            {
                return SslCertificateTrust.CreateForX509Store(selected, sendTrustInHandshake: LocalOnly); // control: known-false-flag
            }

            public static SslCertificateTrust FromConfig(X509Store selected, bool AdvertiseCollection)
            {
                return SslCertificateTrust.CreateForX509Store(selected, sendTrustInHandshake: AdvertiseCollection); // control: parameter-hides-constant
            }

            public static SslCertificateTrust UseDefault(X509Certificate2Collection selected)
            {
                return SslCertificateTrust.CreateForX509Collection(trustList: selected); // control: omitted-false-default
            }

            public static SslCertificateTrust AssignmentExpression(X509Certificate2Collection selected)
            {
                bool sendTrustInHandshake;
                return SslCertificateTrust.CreateForX509Collection(selected, sendTrustInHandshake = true); // control: positional-assignment-mutation
            }

            public static object DescribeChoice(X509Certificate2Collection selected)
            {
                return PreviewTrust.CreateForX509Collection(selected, sendTrustInHandshake: true); // control: local-trust-lookalike
            }

            private static class PreviewTrust
            {
                public static object CreateForX509Collection(X509Certificate2Collection trustList, bool sendTrustInHandshake)
                    => new { Count = trustList.Count, Advertise = sendTrustInHandshake };
            }
        }
        '''),
}
