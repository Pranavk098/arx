output "network_name" {
  description = "Name of the VPC network."
  value       = google_compute_network.this.name
}

output "subnet_id" {
  description = "ID of the private subnet."
  value       = google_compute_subnetwork.private.id
}

output "worm_bucket_name" {
  description = "Name of the GCS evidence bucket with a locked retention policy."
  value       = google_storage_bucket.worm.name
}

output "kms_crypto_key_id" {
  description = "ID of the KMS crypto key that encrypts the evidence bucket."
  value       = google_kms_crypto_key.worm.id
}

output "worm_writer_role_id" {
  description = "ID of the custom role that grants evidence write access on the bucket."
  value       = google_project_iam_custom_role.worm_writer.id
}
