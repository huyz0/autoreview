"""Pinned and provider-shaped Azure perimeter declaration controls."""

from textwrap import dedent

WAF = "terraform-azure-waf-policy-disabled"
PRIVATE = "terraform-azure-private-endpoint-policy"
PROPOSED = "terraform-azure-perimeter-requirements"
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


def app_gateway(*, sku="Standard_v2", root="", listener="", tag="", inline=""):
    return place('''
        resource "azurerm_application_gateway" "fixture" {@tag@
          name                = "audit-gateway"
          resource_group_name = var.resource_group_name
          location            = "westus2"@root@
          sku {
            name     = "@sku@"
            tier     = "@sku@"
            capacity = 2
          }@inline@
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
    ''', tag=tag, root=root, listener=listener, sku=sku, inline=inline)


def app_policy(enabled="true", *, label="fixture"):
    return place('''
        resource "azurerm_web_application_firewall_policy" "@label@" {
          name                = "audit-application-policy-@label@"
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
    ''', enabled=enabled, label=label)


def gateway_inline_waf(enabled):
    return """
          waf_configuration {
            enabled          = @enabled@
            firewall_mode    = "Prevention"
            rule_set_type    = "OWASP"
            rule_set_version = "3.2"
          }""".replace("@enabled@", enabled)


def gateway_path_rule(source):
    return source.replace('rule_type                  = "Basic"', 'rule_type                  = "PathBasedRouting"').replace(
        '    backend_address_pool_name  = "fixture"\n    backend_http_settings_name = "fixture"\n  }\n}',
        '''    url_path_map_name          = "fixture"
  }
  url_path_map {
    name                               = "fixture"
    default_backend_address_pool_name  = "fixture"
    default_backend_http_settings_name = "fixture"
    path_rule {
      name                       = "fixture"
      paths                      = ["/app/*"]
      backend_address_pool_name  = "fixture"
      backend_http_settings_name = "fixture"
    }
  }
}''')


def frontdoor(*, link="true", tag=""):
    return place('''
        resource "azurerm_cdn_frontdoor_profile" "fixture" {
          name                = "audit-profile"
          resource_group_name = var.resource_group_name
          sku_name            = "Premium_AzureFrontDoor"
        }
        resource "azurerm_cdn_frontdoor_endpoint" "fixture" {
          name                     = "audit-endpoint"
          cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.fixture.id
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
          link_to_default_domain       = @link@
        }
    ''', tag=tag, link=link)


def frontdoor_policy(enabled="true", mode="Prevention"):
    return place('''
        resource "azurerm_cdn_frontdoor_firewall_policy" "fixture" {
          name                = "auditfirewall"
          resource_group_name = var.resource_group_name
          sku_name            = "Premium_AzureFrontDoor"
          enabled             = @enabled@
          mode                = "@mode@"
          managed_rule {
            type    = "Microsoft_DefaultRuleSet"
            version = "2.1"
            action  = "Block"
          }
        }
    ''', enabled=enabled, mode=mode)


def frontdoor_binding(endpoint="fixture"):
    return place('''
        resource "azurerm_cdn_frontdoor_security_policy" "fixture" {
          name                     = "auditwaf"
          cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.fixture.id
          security_policies {
            firewall {
              cdn_frontdoor_firewall_policy_id = azurerm_cdn_frontdoor_firewall_policy.fixture.id
              association {
                domain { cdn_frontdoor_domain_id = azurerm_cdn_frontdoor_endpoint.@endpoint@.id }
                patterns_to_match = ["/*"]
              }
            }
          }
        }
    ''', endpoint=endpoint)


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
APP_OVERRIDE_REF = "azurerm_web_application_firewall_policy.override.id"
GATEWAY_POLICY = "\n          firewall_policy_id = " + APP_POLICY_REF
LISTENER_POLICY = "\n            firewall_policy_id = " + APP_OVERRIDE_REF
OTHER_ENDPOINT = '''resource "azurerm_cdn_frontdoor_endpoint" "other" {
  name                     = "audit-other"
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.fixture.id
}
'''

CONTROLS = {
    "gateway-no-waf-standard-v2": {"gateway.tf": app_gateway(tag=marker(APP))},
    "gateway-global-policy": {"gateway.tf": app_gateway(sku="WAF_v2", root="\n          firewall_policy_id = " + APP_POLICY_REF),
                              "policy.tf": app_policy()},
    "gateway-listener-policy": {"gateway.tf": app_gateway(sku="WAF_v2", listener="\n            firewall_policy_id = " + APP_POLICY_REF),
                                "policy.tf": app_policy()},
    "gateway-externally-managed-policy": {"gateway.tf": app_gateway(sku="WAF_v2", root="\n          firewall_policy_id = var.remote_policy_id")},
    "gateway-native-disabled-policy": {"policy.tf": app_policy("false" + baseline(WAF))},
    "gateway-inline-enabled": {"gateway.tf": app_gateway(sku="WAF_v2", inline=gateway_inline_waf("true"))},
    "gateway-inline-disabled": {"gateway.tf": app_gateway(
        sku="WAF_v2", inline=gateway_inline_waf("false" + marker(APP)))},
    "gateway-inline-computed": {"gateway.tf": app_gateway(
        sku="WAF_v2", inline=gateway_inline_waf("var.enabled"))},
    "gateway-bound-disabled-policy": {"gateway.tf": app_gateway(
        sku="WAF_v2", root=GATEWAY_POLICY + marker(APP)), "policy.tf": app_policy("false" + baseline(WAF))},
    "gateway-listener-disabled-override": {"gateway.tf": app_gateway(
        sku="WAF_v2", root=GATEWAY_POLICY, listener=LISTENER_POLICY + marker(APP)),
        "policy.tf": app_policy(), "listener-policy.tf": app_policy("false" + baseline(WAF), label="override")},
    "gateway-listener-enabled-override": {"gateway.tf": app_gateway(
        sku="WAF_v2", root=GATEWAY_POLICY, listener=LISTENER_POLICY),
        "policy.tf": app_policy("false" + baseline(WAF)), "listener-policy.tf": app_policy(label="override")},
    "gateway-path-rule-unresolved-ownership": {"gateway.tf": gateway_path_rule(app_gateway(
        sku="WAF_v2", root=GATEWAY_POLICY)), "policy.tf": app_policy("false" + baseline(WAF))},
    "frontdoor-no-policy": {"route.tf": frontdoor(tag=marker(FRONT))},
    "frontdoor-policy-covered": {"route.tf": frontdoor(), "policy.tf": frontdoor_policy(), "binding.tf": frontdoor_binding()},
    "frontdoor-policy-unrelated-endpoint": {"route.tf": frontdoor(tag=marker(FRONT)) + OTHER_ENDPOINT,
                                          "policy.tf": frontdoor_policy(), "binding.tf": frontdoor_binding("other")},
    "frontdoor-policy-detection-covered": {"route.tf": frontdoor(), "policy.tf": frontdoor_policy(mode="Detection"),
                                           "binding.tf": frontdoor_binding()},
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
