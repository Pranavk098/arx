variable "location" {
  description = "Azure region for every resource."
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

variable "vnet_cidr" {
  description = "Address space of the virtual network."
  type        = string
  default     = "10.80.0.0/16"
}

variable "subnet_cidr" {
  description = "Address prefix of the private subnet that holds the ARX nodes."
  type        = string
  default     = "10.80.1.0/24"
}

variable "endpoint_subnet_cidr" {
  description = "Address prefix of the dedicated subnet for private endpoints."
  type        = string
  default     = "10.80.2.0/24"
}

variable "storage_account_name" {
  description = "Globally unique name of the evidence storage account. 3 to 24 lowercase letters and digits."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9]{3,24}$", var.storage_account_name))
    error_message = "storage_account_name must be 3-24 lowercase letters and digits."
  }
}

variable "key_vault_name" {
  description = "Globally unique name of the Key Vault. 3 to 24 lowercase letters, digits and dashes."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9-]{3,24}$", var.key_vault_name))
    error_message = "key_vault_name must be 3-24 lowercase letters, digits or dashes."
  }
}

variable "worm_retention_days" {
  description = "Immutability period applied to every blob in the storage account."
  type        = number
  default     = 2190

  validation {
    condition     = var.worm_retention_days >= 1
    error_message = "worm_retention_days must be at least 1."
  }
}

variable "key_vault_soft_delete_retention_days" {
  description = "How long a deleted Key Vault stays recoverable. Purge protection requires at least 7."
  type        = number
  default     = 90

  validation {
    condition     = var.key_vault_soft_delete_retention_days >= 7 && var.key_vault_soft_delete_retention_days <= 90
    error_message = "key_vault_soft_delete_retention_days must be between 7 and 90."
  }
}

variable "control_plane_principal_id" {
  description = "Object ID of the identity the ARX control plane runs as (AKS workload identity or a VM identity)."
  type        = string
}

variable "tags" {
  description = "Tags applied to every taggable resource."
  type        = map(string)
  default     = {}
}
