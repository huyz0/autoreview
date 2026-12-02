use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::syntax::{Resource, Source};
use super::{location, resource_finding, TOOL};
use crate::analyzers::artifact_policy::Rule;

pub(in crate::analyzers) const GCP_COMPUTE_SSL_LEGACY_TLS: Rule = Rule {
    id: "terraform-gcp-compute-ssl-policy-legacy-tls",
    category: "security",
    subcategory: "transport.tls",
    tool: TOOL,
    title: "GCP Compute SSL policy allows legacy TLS versions",
    reference: "https://docs.cloud.google.com/load-balancing/docs/ssl-policies-concepts#tls-version-support",
    enabled_by: "Terraform global and regional Google Compute SSL policies",
};

pub(in crate::analyzers) const GCP_COMPUTE_SSL_STATIC_RSA: Rule = Rule {
    id: "terraform-gcp-compute-ssl-policy-static-rsa",
    title: "GCP custom SSL policy enables static RSA key exchange",
    reference: "https://www.rfc-editor.org/rfc/rfc10015.html#section-4",
    ..GCP_COMPUTE_SSL_LEGACY_TLS
};

const TLS_12_ONLY_ECDHE: &[&str] = &[
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
];

const LEGACY_ECDHE: &[&str] = &[
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
];

const TLS_12_ONLY_RSA: &[&str] = &[
    "TLS_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_RSA_WITH_AES_256_GCM_SHA384",
];

const LEGACY_RSA: &[&str] = &[
    "TLS_RSA_WITH_AES_128_CBC_SHA",
    "TLS_RSA_WITH_AES_256_CBC_SHA",
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
];

pub(super) fn inspect(
    path: &str,
    source: &Source<'_>,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    let Some((floor, floor_site)) = setting(source, resource, "min_tls_version", "TLS_1_0") else {
        return;
    };
    let Some((profile, profile_site)) = setting(source, resource, "profile", "COMPATIBLE") else {
        return;
    };
    if !matches!(floor.as_str(), "TLS_1_0" | "TLS_1_1" | "TLS_1_2")
        || !matches!(profile.as_str(), "COMPATIBLE" | "MODERN" | "CUSTOM")
        || source
            .field(resource.body, "name")
            .is_none_or(|name| source.is_null(name.value))
    {
        return;
    }

    let Some((features, features_site)) = configured_features(source, resource) else {
        return;
    };
    let custom = profile == "CUSTOM";
    // The provider requires a nonempty feature list only for CUSTOM.
    if custom == features.is_empty() {
        return;
    }
    let legacy_suite = features.iter().any(|suite| {
        LEGACY_ECDHE.contains(&suite.as_str()) || LEGACY_RSA.contains(&suite.as_str())
    });
    if floor != "TLS_1_2" && (!custom || legacy_suite) {
        let site = floor_site.or(profile_site).unwrap_or(resource.site);
        let mut finding = resource_finding(
            &GCP_COMPUTE_SSL_LEGACY_TLS,
            path, resource, site,
            &format!("Effective minimum TLS version: {}", if floor == "TLS_1_0" { "1.0" } else { "1.1" }),
            "The minimum TLS version and cipher profile allow clients to negotiate TLS 1.0 or 1.1. Set the minimum to TLS_1_2 or use a profile whose ciphers require at least TLS 1.2.",
        );
        for (evidence, label) in [
            (profile_site, "SSL profile"),
            (features_site, "Custom cipher suites"),
        ] {
            if let Some(evidence) = evidence.filter(|evidence| *evidence != site) {
                finding
                    .related_locations
                    .get_or_insert_default()
                    .push(location(path, evidence, label));
            }
        }
        findings.push(finding);
    }

    if let Some(site) = features_site.filter(|_| {
        features.iter().any(|suite| {
            TLS_12_ONLY_RSA.contains(&suite.as_str()) || LEGACY_RSA.contains(&suite.as_str())
        })
    }) {
        let mut finding = resource_finding(
            &GCP_COMPUTE_SSL_STATIC_RSA,
            path, resource, site,
            "custom_features enables static RSA",
            "Remove static RSA suites from the custom profile. Use a supported ECDHE suite for TLS 1.2 or a TLS 1.3 policy when compatible with your clients.",
        );
        if let Some(profile_site) = profile_site {
            finding
                .related_locations
                .get_or_insert_default()
                .push(location(path, profile_site, "CUSTOM SSL profile"));
        }
        findings.push(finding);
    }
}

fn setting<'t>(
    source: &Source<'_>,
    resource: &Resource<'t>,
    name: &str,
    default: &str,
) -> Option<(String, Option<Node<'t>>)> {
    match source.field(resource.body, name) {
        Some(field) if !source.is_null(field.value) => {
            Some((source.string(field.value)?, Some(field.site)))
        }
        Some(_) => Some((default.to_owned(), None)),
        None if !source.has_field(resource.body, name) => Some((default.to_owned(), None)),
        None => None,
    }
}

fn configured_features<'t>(
    source: &Source<'_>,
    resource: &Resource<'t>,
) -> Option<(Vec<String>, Option<Node<'t>>)> {
    let key = "custom_features";
    let field = match source.field(resource.body, key) {
        Some(field) if !source.is_null(field.value) => field,
        Some(_) => return Some((Vec::new(), None)),
        None if !source.has_field(resource.body, key) => return Some((Vec::new(), None)),
        None => return None,
    };
    let features = source
        .literal_sequence(field.value)?
        .into_iter()
        .map(|item| {
            let suite = source.string(item)?;
            let supported = [TLS_12_ONLY_ECDHE, LEGACY_ECDHE, TLS_12_ONLY_RSA, LEGACY_RSA]
                .into_iter()
                .any(|group| group.contains(&suite.as_str()));
            supported.then_some(suite)
        })
        .collect::<Option<Vec<_>>>()?;
    Some((features, Some(field.site)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::run;

    #[test]
    fn compute_ssl_policies_distinguish_legacy_protocols_from_static_rsa() {
        let directory = tempfile::tempdir().unwrap();
        let hcl = r#"resource "google_compute_ssl_policy" "defaults" { # legacy
  name = "defaults"
}
resource "google_compute_region_ssl_policy" "cbc" {
  name = "cbc"
  profile = "CUSTOM"
  min_tls_version = "TLS_1_1" # legacy
  custom_features = toset(["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"])
}
resource "google_compute_ssl_policy" "rsa" {
  name = "rsa"
  profile = "CUSTOM"
  min_tls_version = "TLS_1_2"
  custom_features = ["TLS_RSA_WITH_AES_256_GCM_SHA384"] # rsa
}
resource "google_compute_ssl_policy" "rsa_and_legacy" {
  name = "rsa-and-legacy"
  profile = "CUSTOM" # legacy
  custom_features = ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"] # rsa
}
resource "google_compute_ssl_policy" "tls12_only" {
  name = "tls12-only"
  profile = "CUSTOM"
  min_tls_version = "TLS_1_0"
  custom_features = ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]
}
resource "google_compute_ssl_policy" "restricted" {
  name = "restricted"
  profile = "RESTRICTED"
  min_tls_version = "TLS_1_0"
}
resource "google_compute_ssl_policy" "tls13" {
  name = "tls13"
  profile = "RESTRICTED"
  min_tls_version = "TLS_1_3"
}
resource "google_compute_ssl_policy" "fips" {
  name = "fips"
  profile = "FIPS_202205"
  min_tls_version = "TLS_1_2"
}
resource "google_compute_ssl_policy" "unknown" {
  name = "unknown"
  profile = var.profile
  min_tls_version = "TLS_1_1"
}
resource "google_compute_ssl_policy" "invalid_suites" {
  name = "invalid-suites"
  profile = "CUSTOM"
  custom_features = ["TLS_RSA_WITH_AES_128_CBC_SHA", "NOT_A_GOOGLE_CIPHER"]
}
resource "google_compute_ssl_policy" "unrelated_suites" {
  name = "unrelated-suites"
  profile = "MODERN"
  custom_features = var.suites
}
resource "google_compute_ssl_policy" "duplicate" {
  name = "duplicate"
  min_tls_version = "TLS_1_2"
  min_tls_version = "TLS_1_1"
}
"#;
        let json = r#"{
  "resource": {
    "google_compute_region_ssl_policy": {
      "regional": {
        "name": "regional",
        "profile": "CUSTOM",
        "min_tls_version": "TLS_1_2",
        "custom_features": ["TLS_RSA_WITH_AES_128_GCM_SHA256"]
      },
      "default_minimum": {
        "name": "default-minimum",
        "min_tls_version": null,
        "profile": "MODERN"
      },
      "dynamic_minimum": {
        "name": "dynamic-minimum",
        "min_tls_version": "${var.floor}",
        "profile": "MODERN"
      }
    }
  }
}"#;
        std::fs::write(directory.path().join("policy.tf"), hcl).unwrap();
        std::fs::write(directory.path().join("regional.tf.json"), json).unwrap();
        let report = run(
            directory.path(),
            &["policy.tf".into(), "regional.tf.json".into()],
            |_| true,
        )
        .unwrap();
        let mut actual: Vec<_> = report
            .findings
            .iter()
            .filter_map(|finding| {
                let id = finding.source.rule_id.as_deref()?;
                [GCP_COMPUTE_SSL_LEGACY_TLS.id, GCP_COMPUTE_SSL_STATIC_RSA.id]
                    .contains(&id)
                    .then_some((
                        finding.location.path.as_str(),
                        finding.location.range.start_line,
                        id,
                    ))
            })
            .collect();
        let mut expected: Vec<_> = hcl
            .lines()
            .enumerate()
            .filter_map(|(index, line)| {
                let id = if line.ends_with("# legacy") {
                    GCP_COMPUTE_SSL_LEGACY_TLS.id
                } else if line.ends_with("# rsa") {
                    GCP_COMPUTE_SSL_STATIC_RSA.id
                } else {
                    return None;
                };
                Some(("policy.tf", index as u32 + 1, id))
            })
            .collect();
        expected.extend([
            ("regional.tf.json", 8, GCP_COMPUTE_SSL_STATIC_RSA.id),
            ("regional.tf.json", 13, GCP_COMPUTE_SSL_LEGACY_TLS.id),
        ]);
        actual.sort_unstable();
        expected.sort_unstable();
        assert_eq!(actual, expected);
    }
}
