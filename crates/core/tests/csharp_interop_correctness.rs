use autoreview_core::run_framework_checks;
use std::fs;
use tempfile::TempDir;

const REGIONINFO: &str = "correctness-regioninfo-interop";
const TRUST: &str = "correctness-sslcertificatetrust-handshake-no-trust";

#[test]
fn reports_only_a_short_region_code_written_to_a_pipe_and_trust_lists_sent_in_tls() {
    let source = r#"using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

class InteropChecks {
    void Inspect(X509Certificate2Collection certificates, X509Store store, bool configuredPolicy) {
        _ = SslCertificateTrust.CreateForX509Collection(certificates, true); // report: correctness-sslcertificatetrust-handshake-no-trust
        _ = SslCertificateTrust.CreateForX509Store(store, sendTrustInHandshake: true); // report: correctness-sslcertificatetrust-handshake-no-trust
        _ = SslCertificateTrust.CreateForX509Store(sendTrustInHandshake: true, store: store); // report: correctness-sslcertificatetrust-handshake-no-trust
        _ = SslCertificateTrust.CreateForX509Collection(certificates, false);
        _ = SslCertificateTrust.CreateForX509Store(store);
        _ = SslCertificateTrust.CreateForX509Collection(certificates, configuredPolicy);
        _ = Other.SslCertificateTrust.CreateForX509Collection(certificates, true);
        _ = SslCertificateTrust.CreateForX509Collection(certificates, true, false);

        using (AnonymousPipeServerStream pipe = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable))
        using (StreamWriter writer = new StreamWriter(pipe)) {
            RegionInfo region = new RegionInfo("US");
            writer.WriteLine(region); // report: correctness-regioninfo-interop
            RegionInfo fullCulture = new RegionInfo(new CultureInfo("en-US", false).LCID);
            writer.WriteLine(fullCulture);
            RegionInfo later = new RegionInfo("US");
            later = fullCulture;
            writer.WriteLine(later);
            string US = "en-US";
            RegionInfo dynamic = new RegionInfo(US);
            writer.WriteLine(dynamic);
        }

        using (MemoryStream memory = new MemoryStream())
        using (StreamWriter writer = new StreamWriter(memory)) {
            RegionInfo region = new RegionInfo("US");
            writer.WriteLine(region);
        }
    }
}
"#;
    let repo = TempDir::new().unwrap();
    fs::write(repo.path().join("Interop.cs"), source).unwrap();
    let findings = run_framework_checks(repo.path(), &["Interop.cs".to_owned()]);

    let mut actual: Vec<_> = findings
        .iter()
        .filter_map(|finding| {
            let id = finding.source.rule_id.as_deref()?;
            matches!(id, REGIONINFO | TRUST)
                .then_some((id.to_owned(), finding.location.range.start_line))
        })
        .collect();
    actual.sort_unstable();
    let mut expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let (_, id) = line.split_once("// report: ")?;
            Some((id.trim().to_owned(), index as u32 + 1))
        })
        .collect();
    expected.sort_unstable();
    assert_eq!(actual, expected, "{findings:#?}");
}
