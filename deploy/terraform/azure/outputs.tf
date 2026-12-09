output "vnet_id" {
  description = "ID of the virtual network."
  value       = azurerm_virtual_network.this.id
}

output "private_subnet_id" {
  description = "ID of the private subnet."
  value       = azurerm_subnet.private.id
}

output "storage_account_id" {
  description = "ID of the evidence storage account."
  value       = azurerm_storage_account.worm.id
}

output "evidence_container_name" {
  description = "Name of the evidence blob container."
  value       = azurerm_storage_container.evidence.name
}

output "key_vault_id" {
  description = "ID of the purge-protected Key Vault."
  value       = azurerm_key_vault.worm.id
}

output "key_id" {
  description = "ID of the customer managed key that encrypts the storage account."
  value       = azurerm_key_vault_key.worm.id
}

output "private_endpoint_ip" {
  description = "Private IP address of the blob endpoint inside the VNet."
  value       = azurerm_private_endpoint.blob.private_service_connection[0].private_ip_address
}
