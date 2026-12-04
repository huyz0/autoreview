"""Pinned and provider-shaped Azure perimeter declaration controls."""

from textwrap import dedent

WAF = "terraform-azure-waf-policy-disabled"
PRIVATE = "terraform-azure-private-endpoint-policy"
PROPOSED = "terraform-azure-perimeter-requirements"
FRONT_NATIVE = "terraform-azure-front-door-waf-association"
POLICY = "azurePerimeterRequirements"

RAW = (
    ("best-practice/azure-appgateway-enables-waf", (3, 60), (118,)),
    ("best-practice/azure-frontdoor-enables-waf", (3,), (49,)),
    ("best-practice/azure-frontdoor-use-wafmode", (3, 90), (177, 264, 350, 436)),
    ("security/azure-containergroup-deployed-into-virtualnetwork", (3,), (32,)),
    ("security/azure-eventgrid-domain-network-access", (3, 11), (20,)),
    ("security/apiservice/azure-apiservices-use-virtualnetwork", (3,), (26,)),
)

INPUTS = '''variable "resource_group_name" { type = string }
variable "gateway_subnet_id" { type = string }
variable "public_ip_address_id" { type = string }
variable "aci_subnet_id" { type = string }
variable "aci_subnet_ids" { type = list(string) }
variable "apim_subnet_id" { type = string }
variable "endpoint_subnet_id" { type = string }
variable "remote_policy_id" { type = string }
variable "frontdoor_domain_id" { type = string }
variable "frontdoor_custom_domain_ids" { type = list(string) }
variable "enabled" { type = bool }
variable "network_mode" { type = string }
'''


def marker(check):
    return f" # proposed {check}"


def baseline(rule):
    return f" # baseline {rule}"


def place(source, **fields):
    for key, value in fields.items():
        source = source.replace(f"@{key}@", value)
    return dedent(source).lstrip()


def app_gateway(*, sku="Standard_v2", root="", listener="", tag=""):
    return place('''
        resource "azurerm_application_gateway" "fixture" {@tag@
          name                = "audit-gateway"
          resource_group_name = var.resource_group_name
          location            = "westus2"@root@
          sku {
            name     = "@sku@"
            tier     = "@sku@"
            capacity = 2
          }
          gateway_ip_configuration {
            name      = "gateway"
            subnet_id = var.gateway_subnet_id
          }
          frontend_port {
            name = "http"
            port = 80
          }
          frontend_ip_configuration {
            name                 = "public"
            public_ip_address_id = var.public_ip_address_id
          }
          backend_address_pool {
            name         = "fixture"
            ip_addresses = ["10.24.1.10"]
          }
          backend_http_settings {
            name                  = "fixture"
            cookie_based_affinity = "Disabled"
            port                  = 80
            protocol              = "Http"
          }
          http_listener {
            name                           = "fixture"
            frontend_ip_configuration_name = "public"
            frontend_port_name             = "http"
            protocol                       = "Http"@listener@
          }
          request_routing_rule {
            name                       = "fixture"
            priority                   = 100
            rule_type                  = "Basic"
            http_listener_name         = "fixture"
            backend_address_pool_name  = "fixture"
            backend_http_settings_name = "fixture"
          }
        }
    ''', tag=tag, root=root, listener=listener, sku=sku)


def app_policy(enabled="true"):
    return place('''
        resource "azurerm_web_application_firewall_policy" "fixture" {
          name                = "audit-application-policy"
          resource_group_name = var.resource_group_name
          location            = "westus2"
          policy_settings {
            enabled = @enabled@
            mode    = "Prevention"
          }
          managed_rules {
            managed_rule_set {
              type    = "OWASP"
              version = "3.2"
            }
          }
        }
    ''', enabled=enabled)


def frontdoor(*, link="true", tag="", route_fields="", endpoint_fields=""):
    return place('''
        resource "azurerm_cdn_frontdoor_profile" "fixture" {
          name                = "audit-profile"
          resource_group_name = var.resource_group_name
          sku_name            = "Premium_AzureFrontDoor"
        }
        resource "azurerm_cdn_frontdoor_endpoint" "fixture" {
          name                     = "audit-endpoint"
          cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.fixture.id@endpoint_fields@
        }
        resource "azurerm_cdn_frontdoor_origin_group" "fixture" {
          name                     = "audit-origins"
          cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.fixture.id
          load_balancing {}
        }
        resource "azurerm_cdn_frontdoor_origin" "fixture" {
          name                           = "audit-origin"
          cdn_frontdoor_origin_group_id   = azurerm_cdn_frontdoor_origin_group.fixture.id
          host_name                      = "example.com"
          origin_host_header             = "example.com"
          certificate_name_check_enabled = true
        }
        resource "azurerm_cdn_frontdoor_route" "fixture" {@tag@
          name                          = "audit-route"
          cdn_frontdoor_endpoint_id     = azurerm_cdn_frontdoor_endpoint.fixture.id
          cdn_frontdoor_origin_group_id = azurerm_cdn_frontdoor_origin_group.fixture.id
          cdn_frontdoor_origin_ids      = [azurerm_cdn_frontdoor_origin.fixture.id]
          supported_protocols           = ["Http", "Https"]
          patterns_to_match             = ["/*"]
          https_redirect_enabled        = true
          forwarding_protocol          = "HttpsOnly"
          link_to_default_domain       = @link@@route_fields@
        }
    ''', tag=tag, link=link, route_fields=route_fields, endpoint_fields=endpoint_fields)


def frontdoor_policy(enabled="true", mode="Prevention", sku='"Premium_AzureFrontDoor"'):
    return place('''
        resource "azurerm_cdn_frontdoor_firewall_policy" "fixture" {
          name                = "auditfirewall"
          resource_group_name = var.resource_group_name
          sku_name            = @sku@
          enabled             = @enabled@
          mode                = "@mode@"
          managed_rule {
            type    = "Microsoft_DefaultRuleSet"
            version = "2.1"
            action  = "Block"
          }
        }
    ''', enabled=enabled, mode=mode, sku=sku)


def frontdoor_binding(endpoint="fixture", *, domain=None,
                      firewall="azurerm_cdn_frontdoor_firewall_policy.fixture.id"):
    return place('''
        resource "azurerm_cdn_frontdoor_security_policy" "fixture" {
          name                     = "auditwaf"
          cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.fixture.id
          security_policies {
            firewall {
              cdn_frontdoor_firewall_policy_id = @firewall@
              association {
                domain { cdn_frontdoor_domain_id = @domain@ }
                patterns_to_match = ["/*"]
              }
            }
          }
        }
    ''', domain=domain or f"azurerm_cdn_frontdoor_endpoint.{endpoint}.id", firewall=firewall)


def aci(ip_type="Public", *, subnet=False, tag=""):
    return place('''
        resource "azurerm_container_group" "fixture" {@tag@
          name                = "audit-container"
          resource_group_name = var.resource_group_name
          location            = "westus2"
          ip_address_type     = "@ip_type@"
          os_type             = "Linux"@subnet@
          restart_policy      = "Never"
          container {
            name   = "audit"
            image  = "mcr.microsoft.com/azuredocs/aci-helloworld:latest"
            cpu    = 1
            memory = 1.5@ports@
          }
        }
    ''', tag=tag, ip_type=ip_type, subnet='\n          subnet_ids = [var.aci_subnet_id]' if subnet else '',
        ports='\n            ports {\n              port     = 80\n              protocol = "TCP"\n            }' if ip_type != "None" else '')


def eventgrid(public=None, *, allowlist=False, tag=""):
    return place('''
        resource "azurerm_eventgrid_domain" "fixture" {@header@
          name                = "audit-event-domain"
          resource_group_name = var.resource_group_name
          location            = "westus2"@setting@@allowlist@
        }
    ''', header=tag if public is None else "", setting=(f"\n          public_network_access_enabled = {public}{tag}"
        if public is not None else ""), allowlist='\n          inbound_ip_rule {\n            ip_mask = "192.0.2.0/24"\n            action  = "Allow"\n          }' if allowlist else "")


def apim(sku, mode=None, *, tag=""):
    network = f'\n          virtual_network_type = {mode}' if mode is not None else ''
    if mode in ('"Internal"', '"External"'):
        network += '\n          virtual_network_configuration { subnet_id = var.apim_subnet_id }'
    return place('''
        resource "azurerm_api_management" "fixture" {@tag@
          name                = "audit-api-mgmt"
          resource_group_name = var.resource_group_name
          location            = "westus2"
          publisher_name      = "Fixture"
          publisher_email     = "fixture@example.invalid"
          sku_name            = "@sku@"@network@
        }
    ''', sku=sku, network=network, tag=tag)


ACI_NETWORK = dedent('''\
    resource "azurerm_virtual_network" "fixture" {
      name                = "audit-container-vnet"
      resource_group_name = var.resource_group_name
      location            = "westus2"
      address_space       = ["10.32.0.0/16"]
    }
    resource "azurerm_subnet" "aci" {
      name                 = "containers"
      resource_group_name  = var.resource_group_name
      virtual_network_name = azurerm_virtual_network.fixture.name
      address_prefixes     = ["10.32.1.0/24"]
      delegation {
        name = "container-groups"
        service_delegation {
          name    = "Microsoft.ContainerInstance/containerGroups"
          actions = ["Microsoft.Network/virtualNetworks/subnets/action"]
        }
      }
    }
''')


def private_endpoint(target, subresource):
    return place('''
        resource "azurerm_private_endpoint" "fixture" {
          name                = "audit-private-endpoint"
          resource_group_name = var.resource_group_name
          location            = "westus2"
          subnet_id           = var.endpoint_subnet_id
          private_service_connection {
            name                           = "audit-connection"
            private_connection_resource_id = @target@
            subresource_names              = ["@subresource@"]
            is_manual_connection           = false
          }
        }
    ''', target=target, subresource=subresource)


APP = "applicationGatewayWaf"
FRONT = "frontDoorWafAssociation"
CONTAINER = "containerGroupPrivateNetwork"
EVENT = "eventGridDomainPrivate"
API = "apiManagementClassicVnetInjection"
CHECKS = {
    APP: ["azurerm_application_gateway"], FRONT: ["azurerm_cdn_frontdoor_route"],
    CONTAINER: ["azurerm_container_group"], EVENT: ["azurerm_eventgrid_domain"],
    API: ["azurerm_api_management"],
}

APP_POLICY_REF = "azurerm_web_application_firewall_policy.fixture.id"
OTHER_ENDPOINT = '''resource "azurerm_cdn_frontdoor_endpoint" "other" {
  name                     = "audit-other"
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.fixture.id
}
'''

CUSTOM_DOMAIN_ID = "azurerm_cdn_frontdoor_custom_domain.fixture.id"
CUSTOM_DOMAIN = dedent('''\
    resource "azurerm_cdn_frontdoor_custom_domain" "fixture" {
      name                     = "audit-app"
      cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.fixture.id
      host_name                = "app.example.com"
      tls {
        certificate_type    = "ManagedCertificate"
        minimum_tls_version = "TLS12"
      }
    }
''')
ROUTE_DOMAINS = f"\n          cdn_frontdoor_custom_domain_ids = [{CUSTOM_DOMAIN_ID}]"
CUSTOM_ASSOCIATION = dedent(f'''\
    resource "azurerm_cdn_frontdoor_custom_domain_association" "fixture" {{
      cdn_frontdoor_custom_domain_id = {CUSTOM_DOMAIN_ID}
      cdn_frontdoor_route_ids        = [azurerm_cdn_frontdoor_route.fixture.id]
    }}
''')

CONTROLS = {
    "gateway-no-waf-standard-v2": {"gateway.tf": app_gateway(tag=marker(APP))},
    "gateway-global-policy": {"gateway.tf": app_gateway(sku="WAF_v2", root="\n          firewall_policy_id = " + APP_POLICY_REF),
                              "policy.tf": app_policy()},
    "gateway-listener-policy": {"gateway.tf": app_gateway(sku="WAF_v2", listener="\n            firewall_policy_id = " + APP_POLICY_REF),
                                "policy.tf": app_policy()},
    "gateway-externally-managed-policy": {"gateway.tf": app_gateway(sku="WAF_v2", root="\n          firewall_policy_id = var.remote_policy_id")},
    "gateway-native-disabled-policy": {"policy.tf": app_policy("false" + baseline(WAF))},
    "frontdoor-no-policy": {"route.tf": frontdoor(tag=marker(FRONT))},
    "frontdoor-policy-covered": {"route.tf": frontdoor(), "policy.tf": frontdoor_policy(), "binding.tf": frontdoor_binding()},
    "frontdoor-policy-unrelated-endpoint": {"route.tf": frontdoor(tag=marker(FRONT)) + OTHER_ENDPOINT,
                                          "policy.tf": frontdoor_policy(), "binding.tf": frontdoor_binding("other")},
    "frontdoor-policy-detection-covered": {"route.tf": frontdoor(), "policy.tf": frontdoor_policy(mode="Detection"),
                                           "binding.tf": frontdoor_binding()},
    "frontdoor-policy-explicitly-disabled": {"route.tf": frontdoor(tag=marker(FRONT)),
        "policy.tf": frontdoor_policy("false" + baseline(WAF)), "binding.tf": frontdoor_binding()},
    "frontdoor-policy-enabled-by-default": {"route.tf": frontdoor(),
        "policy.tf": frontdoor_policy(sku="azurerm_cdn_frontdoor_profile.fixture.sku_name").replace(
            "  enabled             = true\n", ""), "binding.tf": frontdoor_binding()},
    "frontdoor-computed-enabled-policy": {"route.tf": frontdoor(),
        "policy.tf": frontdoor_policy("var.enabled"), "binding.tf": frontdoor_binding()},
    "frontdoor-external-firewall": {"route.tf": frontdoor(), "binding.tf": frontdoor_binding(
        firewall="var.remote_policy_id")},
    "frontdoor-computed-security-domain": {"route.tf": frontdoor(), "policy.tf": frontdoor_policy(),
        "binding.tf": frontdoor_binding(domain="var.frontdoor_domain_id")},
    "frontdoor-route-disabled": {"route.tf": frontdoor(route_fields="\n          enabled = false")},
    "frontdoor-endpoint-disabled": {"route.tf": frontdoor(endpoint_fields="\n          enabled = false")},
    "frontdoor-computed-custom-domains": {"route.tf": frontdoor(
        route_fields="\n          cdn_frontdoor_custom_domain_ids = var.frontdoor_custom_domain_ids")},
    "frontdoor-custom-domain-covered": {"route.tf": frontdoor(link="false", route_fields=ROUTE_DOMAINS),
        "domains.tf": CUSTOM_DOMAIN + CUSTOM_ASSOCIATION, "policy.tf": frontdoor_policy(),
        "binding.tf": frontdoor_binding(domain=CUSTOM_DOMAIN_ID)},
    "frontdoor-custom-domain-missing": {"route.tf": frontdoor(link="false", route_fields=ROUTE_DOMAINS,
        tag=marker(FRONT)), "domains.tf": CUSTOM_DOMAIN + CUSTOM_ASSOCIATION},
    "frontdoor-mixed-domain-gap": {"route.tf": frontdoor(route_fields=ROUTE_DOMAINS, tag=marker(FRONT)),
        "domains.tf": CUSTOM_DOMAIN + CUSTOM_ASSOCIATION, "policy.tf": frontdoor_policy(),
        "binding.tf": frontdoor_binding()},
    "frontdoor-route-association-unresolved": {"route.tf": frontdoor(),
        "domains.tf": CUSTOM_DOMAIN + CUSTOM_ASSOCIATION},
    "frontdoor-native-disabled-policy": {"policy.tf": frontdoor_policy("false" + baseline(WAF))},
    "frontdoor-classic-native-disabled-policy": {"classic.tf": dedent(f'''\
        resource "azurerm_frontdoor_firewall_policy" "fixture" {{
          name                = "auditclassic"
          resource_group_name = var.resource_group_name
          enabled             = false{baseline(WAF)}
          mode                = "Prevention"
          custom_rule {{
            name     = "auditmarker"
            enabled  = true
            priority = 1
            type     = "MatchRule"
            action   = "Log"
            match_condition {{
              match_variable = "RequestUri"
              operator       = "Contains"
              match_values   = ["/audit-marker"]
            }}
          }}
        }}
    ''')},
    "frontdoor-native-computed-policy": {"policy.tf": frontdoor_policy("var.enabled")},
    "aci-public": {"container.tf": aci(tag=marker(CONTAINER))},
    "aci-provider-default-public": {"container.tf": aci(tag=marker(CONTAINER)).replace(
        '  ip_address_type     = "Public"\n', "")},
    "aci-private": {"container.tf": aci("Private", subnet=True).replace("var.aci_subnet_id", "azurerm_subnet.aci.id"),
                    "network.tf": ACI_NETWORK},
    "aci-private-external-subnet": {"container.tf": aci("Private", subnet=True)},
    "aci-private-computed-subnets": {"container.tf": aci("Private", subnet=True).replace(
        "[var.aci_subnet_id]", "var.aci_subnet_ids")},
    "aci-computed-ip-type": {"container.tf": aci().replace('"Public"', "var.network_mode")},
    "aci-no-inbound-ip": {"container.tf": aci("None")},
    "eventgrid-public-omitted": {"domain.tf": eventgrid(tag=marker(EVENT))},
    "eventgrid-public-true": {"domain.tf": eventgrid("true", tag=marker(EVENT))},
    "eventgrid-public-allowlisted": {"domain.tf": eventgrid("true", allowlist=True, tag=marker(EVENT))},
    "eventgrid-private": {"domain.tf": eventgrid("false"),
                          "endpoint.tf": private_endpoint("azurerm_eventgrid_domain.fixture.id", "domain")},
    "eventgrid-computed": {"domain.tf": eventgrid("var.enabled")},
    "apim-classic-none": {"apim.tf": apim("Developer_1", tag=marker(API))},
    "apim-classic-internal": {"apim.tf": apim("Premium_1", '"Internal"')},
    "apim-classic-external": {"apim.tf": apim("Developer_1", '"External"')},
    "apim-basic-private-endpoint": {"apim.tf": apim("Basic_1"),
                                   "endpoint.tf": private_endpoint("azurerm_api_management.fixture.id", "Gateway")},
    "apim-consumption-not-injectable": {"apim.tf": apim("Consumption_0")},
    "apim-standard-v2-outbound-only": {"apim.tf": apim("StandardV2_1", '"External"')},
    "apim-computed-network-mode": {"apim.tf": apim("Developer_1", 'var.network_mode')},
    "shipped-private-endpoint-positive": {"search.tf": dedent(f'''\
        resource "azurerm_search_service" "fixture" {{
          name                          = "audit-search"
          resource_group_name           = var.resource_group_name
          location                      = "westus2"
          sku                           = "basic"
          public_network_access_enabled = true{baseline(PRIVATE)}
        }}
    ''')},
}
