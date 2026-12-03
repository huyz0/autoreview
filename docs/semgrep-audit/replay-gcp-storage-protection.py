"""Replay five pinned Google Cloud storage protection declarations exactly."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
RULE = "terraform-gcp-storage-protection-policy"
POLICY = "gcpStorageProtection"
INSTANCE = "google_compute_instance"
DISK = "google_compute_disk"
REGIONAL_DISK = "google_compute_region_disk"
KMS = "google_kms_crypto_key"
BUCKET = "google_storage_bucket"
BIGTABLE = "google_bigtable_instance"
SHARED = runpy.run_path(str(Path(__file__).with_name("replay-gke-operations-policy.py")))
git, commit, replay, write_fixtures = (
    SHARED[name] for name in ("git", "commit", "replay", "write_fixtures")
)

# Category, upstream ID, provider kind, config check, positive resources,
# clean resources, and exact native hit lines.
RAW = (
    ("security", "gcp-compute-boot-disk-encryption", INSTANCE,
     "bootDiskCustomerKey", (3,), (11, 21), (3,)),
    ("security", "gcp-compute-disk-encryption", DISK,
     "computeDiskCustomerKey", (3,), (12, 24), (3,)),
    ("security", "gcp-kms-prevent-destroy", KMS,
     "kmsPreventDestroy", (14, 26), (2,), (20, 26)),
    ("security", "gcp-storage-bucket-uniform-access", BUCKET,
     "bucketUniformAccess", (10, 17), (2,), (10, 20)),
    ("security", "gcp-bigtable-instance-encrypted-with-cmk", BIGTABLE,
     "bigtableClusterKmsKey", (3,), (19,), (7,)),
)


def instance(label, boot, marker=""):
    return f'''resource "{INSTANCE}" "{label}" {{{marker}
  name         = "{label.replace("_", "-")}"
  machine_type = "e2-small"
  zone         = "us-central1-a"
  boot_disk {{
{boot}
  }}
  network_interface {{ network = "default" }}
}}
'''


def disk(label, attributes, *, kind=DISK, marker=""):
    return f'''resource "{kind}" "{label}" {{{marker}
  name = "{label.replace("_", "-")}"
  type = "pd-ssd"
{attributes}
}}
'''


BOOT_IMAGE = '    initialize_params { image = "debian-cloud/debian-12" }'
ZONAL_FIELDS = '  zone = "us-central1-a"\n  size = 20'
REGIONAL_FIELDS = '''  region        = "us-central1"
  replica_zones = ["us-central1-a", "us-central1-b"]
  size          = 20'''
KMS_INPUT = 'variable "kms_key" { type = string }\n'
RAW_INPUT = '''variable "customer_raw_key" {
  type      = string
  sensitive = true
}
'''
WRAPPED_INPUT = '''variable "customer_wrapped_key" {
  type      = string
  sensitive = true
}
'''


CONTROLS = {
    "compute-boot-disks.tf": (INSTANCE, ("bootDiskCustomerKey",), "\n".join((
        KMS_INPUT, WRAPPED_INPUT, 'variable "existing_boot_disk" { type = string }\n',
        instance("created_without_key", BOOT_IMAGE, " # hit"),
        instance("kms_configured", BOOT_IMAGE + "\n    kms_key_self_link = var.kms_key"),
        instance("wrapped_csek", BOOT_IMAGE + "\n    disk_encryption_key_rsa = var.customer_wrapped_key"),
        instance("existing_attached", "    source = var.existing_boot_disk"),
    ))),
    "zonal-disks.tf": (DISK, ("computeDiskCustomerKey",), "\n".join((
        KMS_INPUT, RAW_INPUT, 'variable "custom_image" { type = string }\n',
        disk("omitted", ZONAL_FIELDS, marker=" # hit"),
        disk("source_key_only", ZONAL_FIELDS + """
  image = var.custom_image
  source_image_encryption_key { kms_key_self_link = var.kms_key }""", marker=" # hit"),
        disk("kms_configured", ZONAL_FIELDS + '\n  disk_encryption_key { kms_key_self_link = var.kms_key }'),
        disk("raw_csek", ZONAL_FIELDS + '\n  disk_encryption_key { raw_key = var.customer_raw_key }'),
    ))),
    "regional-disks.tf": (REGIONAL_DISK, ("computeDiskCustomerKey",), "\n".join((
        KMS_INPUT,
        disk("regional_missing", REGIONAL_FIELDS, kind=REGIONAL_DISK, marker=" # hit"),
        disk("regional_configured", REGIONAL_FIELDS + '\n  disk_encryption_key { kms_key_name = var.kms_key }',
             kind=REGIONAL_DISK),
    ))),
    "kms-lifecycle.tf": (KMS, ("kmsPreventDestroy",), '''variable "key_ring" {
  type = string
}

resource "google_kms_crypto_key" "unprotected" {
  name     = "unprotected"
  key_ring = var.key_ring
  lifecycle { prevent_destroy = false } # hit
}

resource "google_kms_crypto_key" "protected" {
  name     = "protected"
  key_ring = var.key_ring
  lifecycle { prevent_destroy = true }
}

data "google_kms_crypto_key" "external" {
  name     = "external"
  key_ring = var.key_ring
}
'''),
    "bucket-uniform-access.tf": (BUCKET, ("bucketUniformAccess",), '''variable "use_uniform_access" {
  type = bool
}

resource "google_storage_bucket" "null_default" {
  name                        = "audit-example-null-access"
  location                    = "US"
  uniform_bucket_level_access = null # hit
}

resource "google_storage_bucket" "uniform" {
  name                        = "audit-example-uniform-access"
  location                    = "US"
  uniform_bucket_level_access = true
}

resource "google_storage_bucket" "computed" {
  name                        = "audit-example-computed-access"
  location                    = "US"
  uniform_bucket_level_access = var.use_uniform_access
}
'''),
    "bigtable-replication.tf": (BIGTABLE, ("bigtableClusterKmsKey",), '''variable "us_kms_key" { type = string }
variable "eu_kms_key" { type = string }
variable "cluster_settings" { type = map(string) }

resource "google_bigtable_instance" "incomplete" {
  name = "audit-incomplete"
  cluster {
    cluster_id   = "audit-incomplete-us"
    zone         = "us-central1-a"
    num_nodes    = 1
    kms_key_name = var.us_kms_key
  }
  cluster {
    cluster_id = "audit-incomplete-eu" # hit
    zone       = "europe-west1-b"
    num_nodes  = 1
  }
}

resource "google_bigtable_instance" "both_regions" {
  name = "audit-both-regions"
  cluster {
    cluster_id   = "audit-everywhere-us"
    zone         = "us-central1-a"
    num_nodes    = 1
    kms_key_name = var.us_kms_key
  }
  cluster {
    cluster_id   = "audit-everywhere-eu"
    zone         = "europe-west1-b"
    num_nodes    = 1
    kms_key_name = var.eu_kms_key
  }
}

resource "google_bigtable_instance" "dynamic_clusters" {
  name = "audit-dynamic-clusters"
  dynamic "cluster" {
    for_each = var.cluster_settings
    content {
      cluster_id   = cluster.key
      zone         = "us-central1-a"
      num_nodes    = 1
      kms_key_name = cluster.value
    }
  }
}
'''),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("detector_commit")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="autoreview-gcp-storage-") as directory:
        output = Path(directory)
        repo = output / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        base = commit(repo, "Empty base")
        fixtures, scopes, expected, controls = write_fixtures(repo, args.upstream, RAW, CONTROLS)
        cases = []
        for label, selected, hits in (
            ("policy off", [], {}),
            ("matching policy", scopes, expected),
            ("nonmatching path", [{**scope, "paths": ["stage/**"]} for scope in scopes], {}),
            ("different resource", [{**scope, "resourceTypes": ["google_sql_database_instance"]}
                                    for scope in scopes], {}),
            ("resource type omitted", [{key: value for key, value in scope.items()
                                        if key != "resourceTypes"} for scope in scopes], expected),
        ):
            case = replay(args.cli, repo, output, base, label, selected, policy=POLICY, rule=RULE)
            assert case["exact_native_hits"] == hits, (case, hits)
            cases.append(case)
    print(json.dumps({
        "semgrep_pin": PIN,
        "detector_commit": args.detector_commit,
        "cli_sha256": hashlib.sha256(args.cli.read_bytes()).hexdigest(),
        "native_rule_id": RULE,
        "pinned_fixtures": fixtures,
        "supplementary_controls": controls,
        "fixture_semantics": [
            (
                "The boot-disk pin omits both initialization and an existing disk source. "
                "Current examples distinguish a newly initialized boot disk from a separately "
                "managed attached disk, whose encryption is outside this declaration."
            ),
            (
                "The disk checks accept declared raw and RSA-wrapped CSEK or Cloud KMS key "
                "references. Regional disks use kms_key_name while zonal disks use "
                "kms_key_self_link. Diagnostics contain the setting only. The source image "
                "key authorizes access to the image, and the destination uses its own declaration."
            ),
            (
                "Bigtable checks every typed literal cluster for a CMEK declaration. Key IAM, "
                "regional validity and deployed key state require separate evidence."
            ),
            (
                "Uniform access follows the declared bucket setting. The Terraform KMS lifecycle "
                "guard applies while the resource remains in configuration. External storage "
                "policies, IAM and deletion through other interfaces are outside these checks."
            ),
        ],
        "cases": cases,
    }, indent=2))


if __name__ == "__main__":
    main()
