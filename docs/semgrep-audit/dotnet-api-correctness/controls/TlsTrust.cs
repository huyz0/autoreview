using System;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace Audit.Controls;

public static class TlsTrust
{
    public static SslCertificateTrust SupportedCollectionChoice(X509Certificate2Collection collection)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
        {
            return SslCertificateTrust.CreateForX509Collection(collection);
        }

        return SslCertificateTrust.CreateForX509Collection(collection, sendTrustInHandshake: true); // baseline-tls
    }

    public static SslCertificateTrust SupportedStoreChoice(X509Store machineStore)
    {
        return SslCertificateTrust.CreateForX509Store(sendTrustInHandshake: true, store: machineStore); // baseline-tls
    }

    public static SslCertificateTrust ExplicitLocalOnly(X509Certificate2Collection collection)
    {
        return SslCertificateTrust.CreateForX509Collection(collection, sendTrustInHandshake: false);
    }

    public static SslCertificateTrust ConfiguredChoice(X509Store store, bool advertiseIssuers)
    {
        return SslCertificateTrust.CreateForX509Store(store, sendTrustInHandshake: advertiseIssuers);
    }

    public static object LocalLookalike()
    {
        return TestTrust.CreateForX509Collection(null, sendTrustInHandshake: true);
    }

    private static class TestTrust
    {
        public static object CreateForX509Collection(object? trustList, bool sendTrustInHandshake) =>
            new object();
    }
}
