use std::collections::{BTreeMap, BTreeSet};

use autoreview_schema::{
    artifact_config::AzureFlexibleDatabaseCheck as Check, AgentFinding, Location,
};
use tree_sitter::Node;

use super::{
    location,
    module_context::direct_reference,
    syntax::{Resource, Source},
    Rule, TOOL,
};

pub(in crate::analyzers) const RULE: Rule = Rule {
    id: "terraform-azure-flexible-database-settings",
    category: "security",
    subcategory: "configuration.insecure",
    tool: TOOL,
    title: "Azure Flexible Server parameter does not meet the selected repository policy",
    reference: "https://learn.microsoft.com/en-us/azure/postgresql/server-parameters/concepts-server-parameters",
    enabled_by: "artifactChecks.terraformPolicies.azureFlexibleDatabaseSettings",
};

const POSTGRES: &str = "azurerm_postgresql_flexible_server";
const MYSQL: &str = "azurerm_mysql_flexible_server";
const POSTGRES_PARAMETER: &str = "azurerm_postgresql_flexible_server_configuration";
const MYSQL_PARAMETER: &str = "azurerm_mysql_flexible_server_configuration";

type Address = (String, String);

#[derive(Default)]
pub(super) struct Module {
    server_addresses: BTreeSet<Address>,
    servers: BTreeMap<Address, Server>,
    settings: BTreeMap<(Address, String), Vec<Setting>>,
    duplicate_servers: BTreeSet<Address>,
    unbound_settings: BTreeSet<(String, String)>,
}

struct Server {
    engine: Engine,
    declaration: Location,
}

#[derive(Clone, Copy)]
enum Engine {
    Postgres(u8),
    Mysql { major: u8, minor: u8 },
}

struct Setting {
    value: Option<String>,
    location: Location,
    checks: BTreeSet<Check>,
}

pub(super) fn relates_to(kind: &str) -> bool {
    matches!(
        kind,
        POSTGRES | MYSQL | POSTGRES_PARAMETER | MYSQL_PARAMETER
    )
}

impl Module {
    pub(super) fn inspect(
        &mut self,
        path: &str,
        source: &Source<'_>,
        kind: &str,
        resource: &Resource<'_>,
        checks: BTreeSet<Check>,
    ) {
        let body = resource.body;
        if source
            .field(body, "count")
            .and_then(|field| source.unsigned_integer(field.value))
            == Some(0)
        {
            return;
        }
        let singleton = !source.has_field(body, "count") && !source.has_field(body, "for_each");
        if matches!(kind, POSTGRES | MYSQL) {
            let Some(name) = source.key_name(resource.name) else {
                return;
            };
            let address = (kind.to_owned(), name);
            if !self.server_addresses.insert(address.clone()) || !singleton {
                self.duplicate_servers.insert(address);
            } else if let Some(engine) = server_engine(source, body, kind) {
                self.servers.insert(
                    address,
                    Server {
                        engine,
                        declaration: location(
                            path,
                            resource.site,
                            "Azure Flexible Server declaration",
                        ),
                    },
                );
            }
            return;
        }
        let provider = match kind {
            POSTGRES_PARAMETER => POSTGRES,
            MYSQL_PARAMETER => MYSQL,
            _ => return,
        };
        let Some(name) = source
            .field(body, "name")
            .and_then(|field| source.string(field.value))
        else {
            return;
        };
        if !matches!(
            name.as_str(),
            "require_secure_transport"
                | "log_checkpoints"
                | "log_connections"
                | "connection_throttle.enable"
                | "ssl_min_protocol_version"
                | "tls_version"
        ) {
            return;
        }
        let Some(owner) = parameter_owner(source, body, provider).filter(|_| singleton) else {
            self.unbound_settings.insert((provider.into(), name));
            return;
        };
        let value = source.field(body, "value");
        let setting = Setting {
            value: value.and_then(|field| source.string(field.value)),
            location: location(
                path,
                value.map_or(resource.site, |field| field.site),
                "Azure Flexible Server parameter",
            ),
            checks,
        };
        self.settings
            .entry((owner, name))
            .or_default()
            .push(setting);
    }

    pub(super) fn needs_siblings(&self) -> bool {
        self.settings
            .values()
            .flatten()
            .any(|setting| !setting.checks.is_empty())
    }

    pub(super) fn findings(self) -> Vec<AgentFinding> {
        self.settings
            .into_iter()
            .filter_map(|((owner, name), settings)| {
                if self.duplicate_servers.contains(&owner)
                    || self
                        .unbound_settings
                        .contains(&(owner.0.clone(), name.clone()))
                {
                    return None;
                }
                let server = self.servers.get(&owner)?;
                let [setting] = settings.as_slice() else {
                    return None;
                };
                let (check, message) =
                    explicit_violation(server.engine, &name, setting.value.as_deref()?)?;
                if !setting.checks.contains(&check) {
                    return None;
                }
                let mut finding = RULE.finding(
                    &setting.location.path,
                    setting.location.range.clone(),
                    &name,
                    message.into(),
                );
                finding.related_locations = Some(vec![server.declaration.clone()]);
                Some(finding)
            })
            .collect()
    }
}

fn server_engine(source: &Source<'_>, body: Node<'_>, kind: &str) -> Option<Engine> {
    let version = source.string(source.field(body, "version")?.value)?;
    if kind == POSTGRES {
        return Some(Engine::Postgres(version.parse().ok()?));
    }
    let mut parts = version.split('.');
    let (major, minor) = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
    if !parts.all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())) {
        return None;
    }
    Some(Engine::Mysql { major, minor })
}

fn parameter_owner(source: &Source<'_>, body: Node<'_>, provider: &str) -> Option<Address> {
    let reference = source.reference_text(source.field(body, "server_id")?.value)?;
    let (kind, name, "id") = direct_reference(&reference)? else {
        return None;
    };
    (kind == provider).then(|| (kind.into(), name.into()))
}

fn explicit_violation(engine: Engine, name: &str, value: &str) -> Option<(Check, &'static str)> {
    if name == "require_secure_transport"
        && value.eq_ignore_ascii_case("off")
        && matches!(
            engine,
            Engine::Postgres(11..=18)
                | Engine::Mysql { major: 5, minor: 7 }
                | Engine::Mysql {
                    major: 8,
                    minor: 0 | 4
                }
        )
    {
        return Some((
            Check::SecureTransport,
            "Enable require_secure_transport on this server so clients must use TLS.",
        ));
    }
    match (engine, name) {
        (Engine::Postgres(11..=18), "log_checkpoints") if value.eq_ignore_ascii_case("off") => Some((
            Check::LogCheckpoints,
            "Enable log_checkpoints and verify that the deployment routes those logs to the intended destination.",
        )),
        (Engine::Postgres(11..=17), "log_connections") if value.eq_ignore_ascii_case("off") => Some((
            Check::LogConnections,
            "Enable log_connections and verify the deployment's log routing and retention.",
        )),
        (Engine::Postgres(11..=17), "connection_throttle.enable") if value.eq_ignore_ascii_case("off") => Some((
            Check::ConnectionThrottling,
            "Enable connection_throttle.enable on this supported server version.",
        )),
        (Engine::Postgres(14..=18), "ssl_min_protocol_version")
        | (Engine::Mysql { major: 8, minor: 0 | 4 }, "tls_version")
            if value.split(',').any(|version| version.trim().eq_ignore_ascii_case("TLSv1.2")) =>
        {
            Some((Check::ExplicitTls13Floor, "Remove TLS 1.2 from this parameter to enforce the configured TLS 1.3 floor. Verify client compatibility before deployment."))
        }
        _ => None,
    }
}
