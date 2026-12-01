public class S {
    void f() {
        conn.setHostnameVerifier(new StrictHostnameVerifier());
    }
}

class Rejects implements javax.net.ssl.X509TrustManager {
    public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType)
            throws java.security.cert.CertificateException {
        /* Start check. */ throw new java.security.cert.CertificateException("Untrusted server"); /* End check. */
    }

    public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String authType)
            throws java.security.cert.CertificateException {
        throw new java.security.cert.CertificateException("Untrusted client");
    }

    public java.security.cert.X509Certificate[] getAcceptedIssuers() {
        return new java.security.cert.X509Certificate[0];
    }
}
