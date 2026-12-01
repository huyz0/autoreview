use autoreview_schema::AgentFinding;
use tree_sitter::Node;

use super::syntax::{Resource, Source};
use super::{resource_finding, Rule, TOOL};

pub(in crate::analyzers) const AZURE_APP_SERVICE_HTTP: Rule = Rule {
    id: "terraform-azure-app-service-allows-http",
    category: "security",
    subcategory: "transport.tls",
    tool: TOOL,
    title: "Azure App Service accepts HTTP requests",
    reference: "https://learn.microsoft.com/en-us/azure/app-service/app-service-security-readme",
    enabled_by: "Terraform Azure App Service and Function App resources",
};

pub(in crate::analyzers) const AZURE_APP_SERVICE_LEGACY_TLS: Rule = Rule {
    id: "terraform-azure-app-service-legacy-tls",
    title: "Azure App Service permits TLS 1.0 or 1.1",
    reference: "https://learn.microsoft.com/en-us/azure/app-service/tls-minimum-version",
    ..AZURE_APP_SERVICE_HTTP
};

pub(in crate::analyzers) const AZURE_APP_SERVICE_PLAINTEXT_FTP: Rule = Rule {
    id: "terraform-azure-app-service-allows-plaintext-ftp",
    title: "Azure App Service permits unencrypted FTP deployments",
    reference: "https://learn.microsoft.com/en-us/azure/app-service/deploy-ftp",
    ..AZURE_APP_SERVICE_HTTP
};

pub(in crate::analyzers) const AZURE_APP_SERVICE_REMOTE_DEBUGGING: Rule = Rule {
    id: "terraform-azure-app-service-remote-debugging",
    subcategory: "access-control.network",
    title: "Azure App Service enables remote debugging",
    ..AZURE_APP_SERVICE_HTTP
};

pub(super) fn inspect(
    path: &str,
    source: &Source<'_>,
    kind: &str,
    resource: &Resource<'_>,
    findings: &mut Vec<AgentFinding>,
) {
    let legacy = match kind {
        "azurerm_app_service"
        | "azurerm_app_service_slot"
        | "azurerm_function_app"
        | "azurerm_function_app_slot" => true,
        "azurerm_linux_web_app"
        | "azurerm_windows_web_app"
        | "azurerm_linux_web_app_slot"
        | "azurerm_windows_web_app_slot"
        | "azurerm_linux_function_app"
        | "azurerm_windows_function_app"
        | "azurerm_linux_function_app_slot"
        | "azurerm_windows_function_app_slot"
        | "azurerm_function_app_flex_consumption" => false,
        _ => return,
    };

    let https = source.field(resource.body, "https_only");
    let http_site = match https {
        Some(field)
            if source.coerced_boolean(field.value) == Some(false)
                || source.is_null(field.value) =>
        {
            Some(field.site)
        }
        None if !source.has_field(resource.body, "https_only") => Some(resource.site),
        _ => None,
    };
    if let Some(site) = http_site {
        findings.push(resource_finding(
            &AZURE_APP_SERVICE_HTTP, path, resource, site,
            "HTTPS-only mode is disabled or omitted",
            "AzureRM defaults this endpoint to accepting HTTP. Set https_only to true so the app requires HTTPS.",
        ));
    }

    if !source
        .dynamic_blocks(resource.body, "site_config")
        .is_empty()
    {
        return;
    }
    let Some(site_config) = source.block(resource.body, "site_config") else {
        return;
    };

    let minimum = if legacy {
        "min_tls_version"
    } else {
        "minimum_tls_version"
    };
    for (key, message) in [
        (minimum, "This app endpoint allows TLS 1.0 or 1.1. Set its minimum to TLS 1.2 or higher."),
        ("scm_minimum_tls_version", "The SCM deployment endpoint allows TLS 1.0 or 1.1. Set its separate minimum to TLS 1.2 or higher."),
    ].into_iter().take(if legacy { 1 } else { 2 }) {
        if let Some(field) = source.field(site_config, key).filter(|field| {
            matches!(source.string(field.value).as_deref(), Some("1.0" | "1.1"))
        }) {
            findings.push(resource_finding(
                &AZURE_APP_SERVICE_LEGACY_TLS, path, resource, field.site, key, message,
            ));
        }
    }

    if let Some(field) = source
        .field(site_config, "remote_debugging_enabled")
        .filter(|field| source.coerced_boolean(field.value) == Some(true))
    {
        findings.push(resource_finding(
            &AZURE_APP_SERVICE_REMOTE_DEBUGGING, path, resource, field.site,
            "remote_debugging_enabled = true",
            "Remote debugging opens a debugging interface on this app. Disable it outside an intentional debugging session.",
        ));
    }

    if kind != "azurerm_function_app_flex_consumption"
        && publishing_credentials_allowed(source, resource.body)
    {
        if let Some(field) = source
            .field(site_config, "ftps_state")
            .filter(|field| source.string(field.value).as_deref() == Some("AllAllowed"))
        {
            findings.push(resource_finding(
                &AZURE_APP_SERVICE_PLAINTEXT_FTP, path, resource, field.site,
                "ftps_state = AllAllowed",
                "The publishing configuration permits plaintext FTP. Disable FTP or require FTPS to protect deployment credentials and files in transit.",
            ));
        }
    }
}

fn publishing_credentials_allowed(source: &Source<'_>, body: Node<'_>) -> bool {
    [
        "ftp_publish_basic_authentication_enabled",
        "webdeploy_publish_basic_authentication_enabled",
    ]
    .into_iter()
    .all(|key| match source.field(body, key) {
        Some(field) => {
            source.is_null(field.value) || source.coerced_boolean(field.value) == Some(true)
        }
        None => !source.has_field(body, key),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::terraform::run;

    #[test]
    fn evaluates_application_and_scm_transport_and_publishing_separately() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("apps.tf"),
            r#"resource "azurerm_app_service" "legacy" {
  site_config {
    min_tls_version          = "1.1"
    ftps_state               = "AllAllowed"
    remote_debugging_enabled = true
  }
}
resource "azurerm_windows_web_app_slot" "slot" {
  https_only = true
  ftp_publish_basic_authentication_enabled = false
  site_config {
    minimum_tls_version     = "1.3"
    scm_minimum_tls_version = "1.0"
    ftps_state              = "AllAllowed"
  }
}
resource "azurerm_linux_function_app" "basic_auth_blocked" {
  https_only = true
  webdeploy_publish_basic_authentication_enabled = false
  site_config {
    ftps_state = "AllAllowed"
  }
}
resource "azurerm_windows_function_app" "unresolved" {
  https_only = var.https
  ftp_publish_basic_authentication_enabled = var.publish
  site_config {
    minimum_tls_version      = var.tls
    remote_debugging_enabled = var.debug
    ftps_state               = "AllAllowed"
  }
}
resource "azurerm_linux_web_app" "secure" {
  https_only = true
  site_config {
    minimum_tls_version     = "1.2"
    scm_minimum_tls_version = "1.3"
    ftps_state              = "FtpsOnly"
  }
}
resource "azurerm_linux_web_app" "computed_block" {
  https_only = true
  dynamic "site_config" {
    for_each = var.configs
    content { ftps_state = "AllAllowed" }
  }
}
"#,
        )
        .unwrap();
        let review = run(directory.path(), &["apps.tf".into()], |_| true).unwrap();
        assert!(review.coverage.is_empty());
        let sites: Vec<_> = review
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.source.rule_id.as_deref().unwrap(),
                    finding.location.range.start_line,
                )
            })
            .collect();
        assert_eq!(
            sites,
            [
                (AZURE_APP_SERVICE_HTTP.id, 1),
                (AZURE_APP_SERVICE_LEGACY_TLS.id, 3),
                (AZURE_APP_SERVICE_REMOTE_DEBUGGING.id, 5),
                (AZURE_APP_SERVICE_PLAINTEXT_FTP.id, 4),
                (AZURE_APP_SERVICE_LEGACY_TLS.id, 13),
            ]
        );
    }

    #[test]
    fn reads_terraform_json_and_does_not_infer_plaintext_ftp_from_omission() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("apps.tf.json"),
            r#"{"resource": {
  "azurerm_function_app_flex_consumption": {
    "public": {"https_only":null, "site_config":[{"minimum_tls_version":"1.0"}]}
  },
  "azurerm_app_service": {"legacy": {"https_only":true}},
  "azurerm_linux_web_app": {
    "modern": {"https_only":"false","site_config":[{"remote_debugging_enabled":true}]},
    "computed": {"https_only":"${var.https}", "site_config":[{"ftps_state":"Disabled"}]}
  }
}}"#,
        )
        .unwrap();
        let review = run(directory.path(), &["apps.tf.json".into()], |_| true).unwrap();
        assert!(review.coverage.is_empty());
        let ids: Vec<_> = review
            .findings
            .iter()
            .map(|finding| finding.source.rule_id.as_deref().unwrap())
            .collect();
        assert_eq!(
            ids,
            [
                AZURE_APP_SERVICE_HTTP.id,
                AZURE_APP_SERVICE_LEGACY_TLS.id,
                AZURE_APP_SERVICE_HTTP.id,
                AZURE_APP_SERVICE_REMOTE_DEBUGGING.id,
            ]
        );
    }
}
