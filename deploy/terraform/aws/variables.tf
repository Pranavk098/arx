variable "region" {
  description = "AWS region for every resource."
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

variable "vpc_cidr" {
  description = "CIDR block of the VPC."
  type        = string
  default     = "10.80.0.0/16"
}

variable "private_subnet_cidrs" {
  description = "Map of availability zone to private subnet CIDR. One subnet per entry."
  type        = map(string)
  default     = {}
}

variable "worm_bucket_name" {
  description = "Name of the evidence bucket. Must be globally unique. Null derives it from name_prefix and the account ID."
  type        = string
  default     = null
}

variable "worm_retention_days" {
  description = "Default Object Lock retention applied to every object written to the evidence bucket."
  type        = number
  default     = 2190

  validation {
    condition     = var.worm_retention_days >= 1
    error_message = "worm_retention_days must be at least 1."
  }
}

variable "kms_deletion_window_in_days" {
  description = "Waiting period before the KMS key is deleted. Between 7 and 30."
  type        = number
  default     = 30

  validation {
    condition     = var.kms_deletion_window_in_days >= 7 && var.kms_deletion_window_in_days <= 30
    error_message = "kms_deletion_window_in_days must be between 7 and 30."
  }
}

variable "eks_cluster_security_group_ids" {
  description = "Security groups of the EKS cluster allowed to reach the interface VPC endpoints on 443."
  type        = list(string)
  default     = []
}

variable "eks_oidc_provider_arn" {
  description = "ARN of the EKS cluster OIDC identity provider, used for the control plane role's trust policy."
  type        = string
}

variable "eks_oidc_provider_url" {
  description = "Issuer URL of the EKS cluster OIDC provider, for example https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE."
  type        = string

  validation {
    condition     = can(regex("^https://", var.eks_oidc_provider_url))
    error_message = "eks_oidc_provider_url must start with https://."
  }
}

variable "kubernetes_namespace" {
  description = "Namespace of the ARX Helm release."
  type        = string
  default     = "arx"
}

variable "kubernetes_service_account" {
  description = "ServiceAccount the ARX control plane runs under."
  type        = string
  default     = "arx"
}

variable "interface_endpoint_services" {
  description = "Interface VPC endpoint service names. Entries with a public DNS name that collides with a gateway endpoint (ecr.api, ecr.dkr, s3) also need dns_options."
  type        = list(string)
  default     = ["bedrock-runtime"]
}

variable "tags" {
  description = "Tags applied to every taggable resource."
  type        = map(string)
  default     = {}
}
