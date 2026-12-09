# ARX Google Cloud landing zone: private VPC, Vertex AI private service access, a retention-locked
# evidence bucket with a rotating KMS key, and write-only access for the control plane.
#
# Nothing here creates an external IP address or a Cloud NAT. Pods reach Google APIs through
# Private Google Access and the service networking peering below.

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

locals {
  # Custom role IDs allow letters, digits, underscores and dots only.
  role_id = "${replace(var.name_prefix, "-", "_")}_worm_writer"
}

# ---------------------------------------------------------------------------------------------
# Network: one private subnet with Private Google Access
# ---------------------------------------------------------------------------------------------

resource "google_compute_network" "this" {
  name                    = "${var.name_prefix}-vpc"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "private" {
  name                     = "${var.name_prefix}-private-${var.region}"
  region                   = var.region
  network                  = google_compute_network.this.id
  ip_cidr_range            = var.subnet_cidr
  private_ip_google_access = true
}

# ---------------------------------------------------------------------------------------------
# Vertex AI private service access: a peering range and the service networking connection
# ---------------------------------------------------------------------------------------------

resource "google_compute_global_address" "private_service_access" {
  name          = "${var.name_prefix}-psa"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 16
  network       = google_compute_network.this.id
}

resource "google_service_networking_connection" "private_service_access" {
  network                 = google_compute_network.this.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.private_service_access.name]
}

# ---------------------------------------------------------------------------------------------
# Cloud KMS: customer managed encryption key for the evidence bucket
# ---------------------------------------------------------------------------------------------

resource "google_kms_key_ring" "worm" {
  name     = "${var.name_prefix}-worm"
  location = var.kms_location
}

resource "google_kms_crypto_key" "worm" {
  name            = "evidence-worm"
  key_ring        = google_kms_key_ring.worm.id
  purpose         = "ENCRYPT_DECRYPT"
  rotation_period = "${var.kms_rotation_days * 86400}s"

  lifecycle {
    # Destroying this key makes every retained evidence object unreadable.
    prevent_destroy = true
  }
}

# ---------------------------------------------------------------------------------------------
# WORM evidence bucket: GCS retention policy in Locked mode
# ---------------------------------------------------------------------------------------------

data "google_storage_project_service_account" "this" {}

# Cloud Storage reads and writes bucket objects with its own service account; it needs the key.
resource "google_kms_crypto_key_iam_member" "storage" {
  crypto_key_id = google_kms_crypto_key.worm.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${data.google_storage_project_service_account.this.email_address}"
}

resource "google_storage_bucket" "worm" {
  name                        = var.worm_bucket_name
  location                    = var.bucket_location
  force_destroy               = false
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  encryption {
    default_kms_key_name = google_kms_crypto_key.worm.id
  }

  retention_policy {
    # SEC 17a-4 / FINRA 4511 retention. Once locked the policy cannot be removed or shortened.
    retention_period = var.worm_retention_days * 86400
    is_locked        = true
  }

  # The enterprise-sinks writer sets a per-object retention and hold when it stores evidence.
  enable_object_retention = true

  depends_on = [google_kms_crypto_key_iam_member.storage]
}

# ---------------------------------------------------------------------------------------------
# Control plane access: create and read evidence objects, never delete or change retention
# ---------------------------------------------------------------------------------------------

resource "google_project_iam_custom_role" "worm_writer" {
  role_id     = local.role_id
  title       = "ARX WORM evidence writer"
  description = "Create and read evidence objects in the retention-locked bucket. No delete, no retention changes."
  stage       = "GA"

  permissions = [
    "storage.objects.create",
    "storage.objects.get",
    "storage.objects.setHold",
    "storage.objects.setRetention",
  ]
}

resource "google_storage_bucket_iam_member" "worm_writer" {
  bucket = google_storage_bucket.worm.name
  role   = google_project_iam_custom_role.worm_writer.id
  member = "serviceAccount:${var.control_plane_service_account_email}"
}

resource "google_kms_crypto_key_iam_member" "worm_writer" {
  crypto_key_id = google_kms_crypto_key.worm.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${var.control_plane_service_account_email}"
}
