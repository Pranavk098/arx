# ARX AWS landing zone: private VPC, WORM evidence bucket, KMS key and the control plane's IAM role.
#
# Nothing here creates an internet gateway, a NAT gateway or a default route. The only ways out of
# the VPC are the VPC endpoints below. The Helm chart is the only other piece you need.

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = local.tags
  }
}

locals {
  tags = merge(var.tags, {
    "arx:module"     = "deploy/terraform/aws"
    "arx:managed-by" = "terraform"
  })

  worm_bucket_name = coalesce(var.worm_bucket_name, "${var.name_prefix}-worm-${data.aws_caller_identity.current.account_id}")

  # EKS OIDC issuer without the scheme, the prefix of the token claim conditions.
  oidc_host = replace(var.eks_oidc_provider_url, "https://", "")
}

data "aws_caller_identity" "current" {}

# ---------------------------------------------------------------------------------------------
# Network: private subnets only
# ---------------------------------------------------------------------------------------------

resource "aws_vpc" "this" {
  cidr_block = var.vpc_cidr

  enable_dns_support   = true # VPC endpoints and private DNS resolution depend on it
  enable_dns_hostnames = true
}

resource "aws_subnet" "private" {
  for_each = var.private_subnet_cidrs

  vpc_id                  = aws_vpc.this.id
  cidr_block              = each.value
  availability_zone       = each.key
  map_public_ip_on_launch = false

  tags = {
    "arx:subnet" = "private"
  }
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.this.id

  # Intentionally no aws_route: the route table keeps only its local route.
}

resource "aws_route_table_association" "private" {
  for_each       = aws_subnet.private
  subnet_id      = each.value.id
  route_table_id = aws_route_table.private.id
}

# ---------------------------------------------------------------------------------------------
# VPC endpoints: reach AWS services without leaving the Amazon network
# ---------------------------------------------------------------------------------------------

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"

  route_table_ids = [aws_route_table.private.id]
}

resource "aws_security_group" "endpoints" {
  name        = "${var.name_prefix}-vpc-endpoints"
  description = "HTTPS from the ARX cluster security groups to the interface VPC endpoints"
  vpc_id      = aws_vpc.this.id

  ingress {
    description     = "HTTPS from the cluster"
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    security_groups = var.eks_cluster_security_group_ids
  }

  egress {
    description     = "Replies to the cluster only"
    from_port       = 0
    to_port         = 0
    protocol        = "-1"
    security_groups = var.eks_cluster_security_group_ids
  }
}

resource "aws_vpc_endpoint" "interface" {
  for_each = toset(var.interface_endpoint_services)

  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${var.region}.${each.value}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = [for subnet in aws_subnet.private : subnet.id]
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
}

# ---------------------------------------------------------------------------------------------
# KMS customer managed key for the evidence bucket
# ---------------------------------------------------------------------------------------------

resource "aws_kms_key" "worm" {
  description             = "${var.name_prefix} evidence bucket encryption key"
  enable_key_rotation     = true
  deletion_window_in_days = var.kms_deletion_window_in_days

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "RootAccountAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "ControlPlaneUse"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.control_plane.arn }
        Action = [
          "kms:Decrypt",
          "kms:DescribeKey",
          "kms:GenerateDataKey*"
        ]
        Resource = "*"
      }
    ]
  })

  lifecycle {
    # Destroying this key makes every retained evidence object unreadable.
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "worm" {
  name          = "alias/${var.name_prefix}-worm"
  target_key_id = aws_kms_key.worm.key_id
}

# ---------------------------------------------------------------------------------------------
# WORM evidence bucket: S3 Object Lock in COMPLIANCE mode
# ---------------------------------------------------------------------------------------------

resource "aws_s3_bucket" "worm" {
  bucket        = local.worm_bucket_name
  force_destroy = false
}

resource "aws_s3_bucket_versioning" "worm" {
  bucket = aws_s3_bucket.worm.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "worm" {
  bucket = aws_s3_bucket.worm.id

  # The only valid value. Enables versioning and Object Lock for the life of the bucket.
  object_lock_enabled = "Enabled"

  rule {
    default_retention {
      # SEC 17a-4 / FINRA 4511 retention. COMPLIANCE: no account, including root, can shorten or
      # remove the retention of an object before it expires.
      mode = "COMPLIANCE"
      days = var.worm_retention_days
    }
  }

  depends_on = [aws_s3_bucket_versioning.worm]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "worm" {
  bucket = aws_s3_bucket.worm.id

  rule {
    bucket_key_enabled = true

    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.worm.arn
    }
  }
}

resource "aws_s3_bucket_public_access_block" "worm" {
  bucket = aws_s3_bucket.worm.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "worm" {
  bucket = aws_s3_bucket.worm.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.worm.arn,
          "${aws_s3_bucket.worm.arn}/*"
        ]
        Condition = {
          Bool = { "aws:SecureTransport" = "false" }
        }
      }
    ]
  })
}

# ---------------------------------------------------------------------------------------------
# Control plane IAM role (IRSA): write evidence, use the key, nothing else
# ---------------------------------------------------------------------------------------------

data "aws_iam_policy_document" "control_plane_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [var.eks_oidc_provider_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.oidc_host}:sub"
      values   = ["system:serviceaccount:${var.kubernetes_namespace}:${var.kubernetes_service_account}"]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.oidc_host}:aud"
      values   = ["sts.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "control_plane" {
  name               = "${var.name_prefix}-control-plane"
  assume_role_policy = data.aws_iam_policy_document.control_plane_trust.json
}

data "aws_iam_policy_document" "control_plane" {
  statement {
    sid = "WriteEvidence"
    actions = [
      "s3:GetObject",
      "s3:PutObject"
    ]
    resources = ["${aws_s3_bucket.worm.arn}/*"]
  }

  statement {
    sid = "UseEvidenceKey"
    actions = [
      "kms:Decrypt",
      "kms:DescribeKey",
      "kms:GenerateDataKey*"
    ]
    resources = [aws_kms_key.worm.arn]
  }
}

resource "aws_iam_role_policy" "control_plane" {
  name   = "${var.name_prefix}-control-plane"
  role   = aws_iam_role.control_plane.id
  policy = data.aws_iam_policy_document.control_plane.json
}
