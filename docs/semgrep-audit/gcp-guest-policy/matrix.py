"""Current Google Compute Engine guest controls, evaluated only as Terraform source."""

from textwrap import dedent

VM = "google_compute_instance"
TEMPLATE = "google_compute_instance_template"
REGIONAL_TEMPLATE = "google_compute_region_instance_template"
PROJECT = "google_compute_project_metadata"
PROJECT_ITEM = "google_compute_project_metadata_item"
COMPUTE = "terraform-gcp-compute-requirements"
INTEGRITY = "terraform-gcp-shielded-integrity-monitoring-disabled"
OS_LOGIN = "terraform-gcp-instance-disables-os-login"
SERIAL = "terraform-gcp-instance-enables-serial-console"
POLICY = "gcpComputeRequirements"

RAW = (
    ("best-practice/gcp-compute-shielded-vm", INTEGRITY, (3, 12), (23,), (18,)),
    ("best-practice/gcp-compute-template-shielded-vm", INTEGRITY, (3,), (14, 23), (9,)),
    ("security/gcp-compute-os-login", OS_LOGIN, (3,), (14, 25), (9,)),
    ("security/gcp-compute-serial-ports", SERIAL, (3,), (14, 22), (9,)),
)

DEBIAN = '"projects/debian-cloud/global/images/family/debian-12"'
WINDOWS = '"projects/windows-cloud/global/images/family/windows-2022"'


def metadata(*settings):
    return "  metadata = {\n" + "".join(f"    {line}\n" for line in settings) + "  }\n"


def shielded(*settings):
    return "  shielded_instance_config {\n" + "".join(f"    {line}\n" for line in settings) + "  }\n"


def vm(*extra, kind=VM, image=DEBIAN, project="guest-policy-fixture", label="audit", header=""):
    attrs = (f'  project      = "{project}"\n' if project else "") + f'  name         = "guest-audit-{label}"\n  machine_type = "e2-medium"\n'
    if kind == VM:
        attrs += '  zone         = "us-central1-a"\n'
        disk = f'  boot_disk {{\n    initialize_params {{\n      image = {image}\n    }}\n  }}\n'
    else:
        if kind == REGIONAL_TEMPLATE:
            attrs += '  region = "us-central1"\n'
        disk = f'  disk {{\n    boot = true\n    source_image = {image}\n  }}\n'
    nic = '  network_interface {\n    network = "default"\n  }\n'
    return f'resource "{kind}" "{label}" {{{header}\n' + attrs + disk + nic + "".join(extra) + "}\n"


def project_metadata(*settings, project="guest-policy-fixture", kind=PROJECT, override=False):
    attrs = f'  project = "{project}"\n'
    if kind == PROJECT_ITEM:
        key, value = settings
        attrs += f'  key   = "{key}"\n  value = {value}\n'
    else:
        block = metadata(*settings)
        if not override and all(not setting.startswith("enable-oslogin") for setting in settings):
            block = block.replace("metadata = {", "metadata = {" + effect(COMPUTE), 1)
        attrs += block
    return f'resource "{kind}" "settings" {{\n' + attrs + "}\n"


def effect(name):
    return f" # baseline {name}"


def proposed(name):
    return f" # proposed {name}"


CHECKS = {
    "shieldedSecureBoot": [VM, TEMPLATE, REGIONAL_TEMPLATE],
    "shieldedVtpm": [VM, TEMPLATE, REGIONAL_TEMPLATE],
    "inheritedOsLogin": [VM],
    "inheritedSerialConsole": [VM],
}

CONTROLS = {
    "shielded-disabled-integrity": {"vm.tf": vm(shielded('enable_integrity_monitoring = false' + effect(INTEGRITY), 'enable_secure_boot = true'))},
    "shielded-plain-omit": {"vm.tf": vm(header=proposed("shieldedSecureBoot"))},
    "shielded-explicit-opt-out": {"vm.tf": vm(shielded('enable_secure_boot = false' + proposed("shieldedSecureBoot")))},
    "shielded-explicit-clean": {"vm.tf": vm(shielded('enable_secure_boot = true', 'enable_vtpm = true', 'enable_integrity_monitoring = true'))},
    "shielded-vtpm-disabled": {"vm.tf": vm(shielded('enable_vtpm = false' + proposed("shieldedVtpm"), 'enable_secure_boot = true'))},
    "shielded-regional-default": {"template.tf": vm(kind=REGIONAL_TEMPLATE, header=proposed("shieldedSecureBoot"))},
    "shielded-global-default": {"template.tf": vm(kind=TEMPLATE, header=proposed("shieldedSecureBoot"))},
    "shielded-template-disabled-integrity": {"template.tf": vm(shielded('enable_integrity_monitoring = false' + effect(INTEGRITY), 'enable_secure_boot = true'), kind=TEMPLATE)},
    "shielded-inherited-template": {"main.tf": vm(shielded('enable_secure_boot = true'), kind=TEMPLATE) + dedent('''
        resource "google_compute_instance_from_template" "derived" {
          name                     = "guest-audit-derived"
          project                  = "guest-policy-fixture"
          zone                     = "us-central1-a"
          source_instance_template = google_compute_instance_template.audit.self_link_unique
        }
        ''')},
    "shielded-computed-image": {"vm.tf": vm(image="var.boot_image") + 'variable "boot_image" { type = string }\n'},
    "shielded-computed-secure-boot": {"vm.tf": vm(shielded('enable_secure_boot = var.secure_boot')) + 'variable "secure_boot" { type = bool }\n'},
    "oslogin-explicit-override": {
        "project.tf": project_metadata('enable-oslogin = "TRUE"'),
        "vm.tf": vm(metadata('enable-oslogin = "FALSE"' + effect(OS_LOGIN))),
    },
    "oslogin-inherits-project-enabled": {
        "project.tf": project_metadata('enable-oslogin = "TRUE"'), "vm.tf": vm(),
    },
    "oslogin-inherits-project-disabled": {
        "project.tf": project_metadata('enable-oslogin = "FALSE"' + effect(COMPUTE)),
        "vm.tf": vm(header=proposed("inheritedOsLogin")),
    },
    "oslogin-instance-enables": {
        "project.tf": project_metadata('enable-oslogin', '"FALSE"' + effect(COMPUTE), kind=PROJECT_ITEM),
        "vm.tf": vm(metadata('enable-oslogin = "TRUE"')),
    },
    "oslogin-windows-nonapplicable": {
        "project.tf": project_metadata('enable-oslogin = "FALSE"' + effect(COMPUTE)),
        "vm.tf": vm(image=WINDOWS),
    },
    "oslogin-windows-explicit-inapplicable": {
        "vm.tf": vm(metadata('enable-oslogin = "FALSE"' + effect(OS_LOGIN)), image=WINDOWS),
    },
    "oslogin-unresolved-project": {
        "project.tf": project_metadata('enable-oslogin = "FALSE"' + effect(COMPUTE)),
        "vm.tf": vm(project=None),
    },
    "oslogin-project-settings-outside-module": {"vm.tf": vm(project="guest-policy-unavailable")},
    "oslogin-different-project": {
        "project.tf": project_metadata('enable-oslogin = "FALSE"' + effect(COMPUTE), project="guest-policy-sibling"),
        "vm.tf": vm(),
    },
    "serial-directly-on": {"vm.tf": vm(metadata('serial-port-enable = "TRUE"' + effect(SERIAL)))},
    "serial-directly-off": {"vm.tf": vm(metadata('serial-port-enable = "FALSE"'))},
    "serial-logging-only": {"vm.tf": vm(metadata('serial-port-logging-enable = "TRUE"'))},
    "serial-inherits-project-enabled": {
        "project.tf": project_metadata('serial-port-enable', '"TRUE"', kind=PROJECT_ITEM),
        "vm.tf": vm(header=proposed("inheritedSerialConsole")),
    },
    "serial-explicit-disable-overrides-project": {
        "project.tf": project_metadata('serial-port-enable = "TRUE"'),
        "vm.tf": vm(metadata('serial-port-enable = "FALSE"')),
    },
    "serial-computed-instance-override": {
        "project.tf": project_metadata('serial-port-enable = "TRUE"'),
        "vm.tf": vm(metadata('serial-port-enable = var.serial_console')) + 'variable "serial_console" { type = string }\n',
    },
    "serial-overridden-project": {
        "project.tf": project_metadata('serial-port-enable = "TRUE"'), "vm.tf": vm(),
        "project_override.tf": project_metadata('serial-port-enable = "FALSE"', override=True),
    },
    "serial-different-project": {
        "project.tf": project_metadata('serial-port-enable = "TRUE"', project="guest-policy-sibling"),
        "vm.tf": vm(),
    },
    "unrelated-oslogin-variable": {
        "settings.tf": dedent('''\
        locals {
          recovery_defaults = {
            "serial-port-enable" = "TRUE"
            "enable-oslogin" = "FALSE"
          }
        }
        '''),
    },
}
