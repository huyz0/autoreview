using System;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace Audit.Controls;

public static class WindowsTrust
{
    public static SslCertificateTrust? IncompatibleCollection(X509Certificate2Collection collection)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        return SslCertificateTrust.CreateForX509Collection(collection, true); // baseline-tls
    }

    public static void IncompatibleCurrentUserStore()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        _ = SslCertificateTrust.CreateForX509Store(store, sendTrustInHandshake: true); // baseline-tls
    }
}
