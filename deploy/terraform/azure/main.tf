# ARX Azure landing zone: private VNet, a WORM storage account with a customer managed key, and a
# private endpoint for it.
#
# Nothing here creates a public IP address. The subnet carries a network security group that denies
# outbound traffic to the Internet, so the only reachable services are those inside the VNet and
# those reached through private endpoints.

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {
    key_vault {
      # A destroyed vault stays soft-deleted and recoverable. Its key is never purged by Terraform.
      purge_soft_delete_on_destroy = false
    }
  }

  # Registering resource providers needs subscription-wide permissions the deployment should not have.
  resource_provider_registrations = "none"
}

data "azurerm_client_config" "current" {}

locals {
  # The ARM resource ID of the evidence container. The immutability policy and the role assignment
  # below are both attached to this ID rather than to the whole storage account.
  evidence_container_resource_manager_id = "${azurerm_storage_account.worm.id}/blobServices/default/containers/evidence"
}

resource "azurerm_resource_group" "this" {
  name     = "${var.name_prefix}-rg"
  location = var.location
  tags     = var.tags
}

# ---------------------------------------------------------------------------------------------
# Network: private subnets, no outbound path to the Internet
# ---------------------------------------------------------------------------------------------

resource "azurerm_virtual_network" "this" {
  name                = "${var.name_prefix}-vnet"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  address_space       = [var.vnet_cidr]
  tags                = var.tags
}

resource "azurerm_subnet" "private" {
  name                 = "${var.name_prefix}-private"
  resource_group_name  = azurerm_resource_group.this.name
  virtual_network_name = azurerm_virtual_network.this.name
  address_prefixes     = [var.subnet_cidr]

  # VMs in this subnet get no default outbound Internet access.
  default_outbound_access_enabled = false
}

# Private endpoints need a subnet where network policies on private endpoints are disabled.
resource "azurerm_subnet" "endpoints" {
  name                 = "${var.name_prefix}-endpoints"
  resource_group_name  = azurerm_resource_group.this.name
  virtual_network_name = azurerm_virtual_network.this.name
  address_prefixes     = [var.endpoint_subnet_cidr]

  # Private endpoints need a subnet where network policies on private endpoints are disabled.
  private_endpoint_network_policies = "Disabled"
}

resource "azurerm_network_security_group" "private" {
  name                = "${var.name_prefix}-nsg"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  tags                = var.tags

  security_rule {
    name                       = "DenyInternetOutbound"
    priority                   = 100
    direction                  = "Outbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "Internet"
  }
}

resource "azurerm_subnet_network_security_group_association" "private" {
  subnet_id                 = azurerm_subnet.private.id
  network_security_group_id = azurerm_network_security_group.private.id
}

# ---------------------------------------------------------------------------------------------
# Key Vault: purge-protected, RBAC authorization, no public network access
# ---------------------------------------------------------------------------------------------

resource "azurerm_user_assigned_identity" "storage" {
  name                = "${var.name_prefix}-storage-identity"
  resource_group_name = azurerm_resource_group.this.name
  location            = azurerm_resource_group.this.location
  tags                = var.tags
}

resource "azurerm_key_vault" "worm" {
  name                          = var.key_vault_name
  location                      = azurerm_resource_group.this.location
  resource_group_name           = azurerm_resource_group.this.name
  tenant_id                     = data.azurerm_client_config.current.tenant_id
  sku_name                      = "standard"
  rbac_authorization_enabled    = true
  public_network_access_enabled = false
  soft_delete_retention_days    = var.key_vault_soft_delete_retention_days
  # Purge protection is the key's WORM property: a deleted vault cannot be purged, so the key that
  # decrypts every retained evidence object cannot be destroyed.
  purge_protection_enabled = true
  tags                     = var.tags
}

resource "azurerm_key_vault_key" "worm" {
  name         = "arx-evidence-worm"
  key_vault_id = azurerm_key_vault.worm.id
  key_type     = "RSA"
  key_size     = 4096
  key_opts     = ["decrypt", "encrypt", "sign", "unwrapKey", "verify", "wrapKey"]

  lifecycle {
    prevent_destroy = true
  }
}

# The storage account uses this identity to unwrap the key.
resource "azurerm_role_assignment" "storage_key_user" {
  scope                = azurerm_key_vault.worm.id
  role_definition_name = "Key Vault Crypto Service Encryption User"
  principal_id         = azurerm_user_assigned_identity.storage.principal_id
}

# ---------------------------------------------------------------------------------------------
# WORM storage: account-level immutability policy, locked
# ---------------------------------------------------------------------------------------------

resource "azurerm_storage_account" "worm" {
  name                              = var.storage_account_name
  resource_group_name               = azurerm_resource_group.this.name
  location                          = azurerm_resource_group.this.location
  account_tier                      = "Standard"
  account_kind                      = "StorageV2"
  account_replication_type          = "ZRS"
  access_tier                       = "Hot"
  shared_access_key_enabled         = false
  public_network_access_enabled     = false
  default_to_oauth_authentication   = true
  infrastructure_encryption_enabled = true
  tags                              = var.tags

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.storage.id]
  }

  blob_properties {
    versioning_enabled = true
  }
}

resource "azurerm_storage_account_customer_managed_key" "worm" {
  storage_account_id = azurerm_storage_account.worm.id
  key_vault_id       = azurerm_key_vault.worm.id
  key_name           = azurerm_key_vault_key.worm.name
  key_version        = azurerm_key_vault_key.worm.version

  depends_on = [azurerm_role_assignment.storage_key_user]
}

# ---------------------------------------------------------------------------------------------
# WORM storage: a locked immutability policy on the evidence container
# ---------------------------------------------------------------------------------------------

resource "azurerm_storage_container" "evidence" {
  name                  = "evidence"
  storage_account_id    = azurerm_storage_account.worm.id
  container_access_type = "private"
}

resource "azurerm_storage_container_immutability_policy" "worm" {
  storage_container_resource_manager_id = local.evidence_container_resource_manager_id

  # SEC 17a-4 / FINRA 4511 retention, in days, for every blob in the container.
  immutability_period_in_days = var.worm_retention_days

  # A locked policy cannot be removed and its period can only be extended.
  locked = true
}

# ---------------------------------------------------------------------------------------------
# Private endpoint for the evidence container
# ---------------------------------------------------------------------------------------------

resource "azurerm_private_dns_zone" "blob" {
  name                = "privatelink.blob.core.windows.net"
  resource_group_name = azurerm_resource_group.this.name
  tags                = var.tags
}

resource "azurerm_private_dns_zone_virtual_network_link" "blob" {
  name                  = "${var.name_prefix}-blob-dns-link"
  resource_group_name   = azurerm_resource_group.this.name
  private_dns_zone_name = azurerm_private_dns_zone.blob.name
  virtual_network_id    = azurerm_virtual_network.this.id
  registration_enabled  = false
  tags                  = var.tags
}

resource "azurerm_private_endpoint" "blob" {
  name                = "${var.name_prefix}-blob-endpoint"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  subnet_id           = azurerm_subnet.endpoints.id
  tags                = var.tags

  private_service_connection {
    name                           = "${var.name_prefix}-blob-connection"
    private_connection_resource_id = azurerm_storage_account.worm.id
    is_manual_connection           = false
    subresource_names              = ["blob"]
  }

  private_dns_zone_group {
    name                 = "${var.name_prefix}-blob-dns-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.blob.id]
  }
}

# ---------------------------------------------------------------------------------------------
# Control plane access: read and write blobs in the evidence container only. The scope stops short
# of the storage account, so the identity cannot create containers outside the immutability policy.
# ---------------------------------------------------------------------------------------------

resource "azurerm_role_assignment" "worm_writer" {
  scope                = local.evidence_container_resource_manager_id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = var.control_plane_principal_id
}
