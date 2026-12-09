output "vpc_id" {
  description = "ID of the VPC."
  value       = aws_vpc.this.id
}

output "private_subnet_ids" {
  description = "IDs of the private subnets, keyed by availability zone."
  value       = { for az, subnet in aws_subnet.private : az => subnet.id }
}

output "worm_bucket_name" {
  description = "Name of the S3 evidence bucket with Object Lock in COMPLIANCE mode."
  value       = aws_s3_bucket.worm.id
}

output "worm_bucket_arn" {
  description = "ARN of the S3 evidence bucket."
  value       = aws_s3_bucket.worm.arn
}

output "kms_key_arn" {
  description = "ARN of the customer managed key that encrypts the evidence bucket."
  value       = aws_kms_key.worm.arn
}

output "control_plane_role_arn" {
  description = "ARN of the IAM role the ARX control plane assumes through its service account."
  value       = aws_iam_role.control_plane.arn
}

output "interface_endpoint_ids" {
  description = "IDs of the interface VPC endpoints, keyed by service name."
  value       = { for service, endpoint in aws_vpc_endpoint.interface : service => endpoint.id }
}
