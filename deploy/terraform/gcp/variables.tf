variable "project_id" {
  description = "Google Cloud project ID that receives the resources."
  type        = string
}

variable "region" {
  description = "Google Cloud region for the network, subnet and default bucket location."
  type        = string
}

variable "name_prefix" {
  description = "Prefix for resource names. Lowercase letters, digits and dashes; starts with a letter."
  type        = string
  default     = "arx"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,20}$", var.name_prefix))
    error_message = "name_prefix must be 2-21 characters: lowercase letters, digits and dashes, starting with a letter."
  }
}

variable "subnet_cidr" {
  description = "CIDR range of the private subnet."
  type        = string
  default     = "10.80.0.0/24"
}

variable "worm_bucket_name" {
  description = "Globally unique name of the evidence bucket."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9._-]{1,61}[a-z0-9]$", var.worm_bucket_name))
    error_message = "worm_bucket_name must be a valid bucket name: 3-63 lowercase letters, digits, dots, underscores or dashes."
  }
}

variable "bucket_location" {
  description = "Location of the evidence bucket. The KMS key ring must be in a matching location."
  type        = string
}

variable "worm_retention_days" {
  description = "Retention period of the bucket policy, in days."
  type        = number
  default     = 2190

  validation {
    condition     = var.worm_retention_days >= 1 && var.worm_retention_days <= 36500
    error_message = "worm_retention_days must be between 1 and 36500."
  }
}

variable "kms_location" {
  description = "Location of the KMS key ring. Must be compatible with bucket_location."
  type        = string
}

variable "kms_rotation_days" {
  description = "Automatic rotation period of the KMS key, in days. At most 365."
  type        = number
  default     = 90

  validation {
    condition     = var.kms_rotation_days >= 1 && var.kms_rotation_days <= 365
    error_message = "kms_rotation_days must be between 1 and 365."
  }
}

variable "control_plane_service_account_email" {
  description = "Email of the Google service account the ARX control plane runs as (GKE Workload Identity or a VM)."
  type        = string
}
