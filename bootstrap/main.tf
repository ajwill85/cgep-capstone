######################################################################
# Pipeline bootstrap — applied once, by hand, outside the pipeline.
#
# Creates what the GitHub Actions pipeline needs before it can run:
#   - an S3 bucket (KMS-encrypted, versioned) for Terraform remote state
#   - the GitHub OIDC identity provider
#   - two roles GitHub assumes with short-lived credentials:
#       plan  — read-only, for pull requests and the plan job on main
#       apply — scoped deploy rights, for the main branch only
#
# This root keeps local state (bootstrap/terraform.tfstate) and is never
# touched by `make destroy`, so the pipeline's foundations survive
# workload teardown.
######################################################################

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project   = "acme-health-intake"
      ManagedBy = "terraform-bootstrap"
      Purpose   = "ci-pipeline"
    }
  }
}

data "aws_caller_identity" "current" {}

locals {
  account_id  = data.aws_caller_identity.current.account_id
  prefix      = "acme-health-intake"
  oidc_host   = "token.actions.githubusercontent.com"
  repo_sub    = "repo:${var.github_repo}"
  state_key   = "cgep-capstone/terraform.tfstate"
  role_prefix = "arn:aws:iam::${local.account_id}:role/${local.prefix}-"
}

######################################################################
# Remote state
######################################################################

resource "aws_kms_key" "tfstate" {
  description             = "Acme Health Terraform state encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 7
}

resource "aws_kms_alias" "tfstate" {
  name          = "alias/${local.prefix}-tfstate"
  target_key_id = aws_kms_key.tfstate.key_id
}

resource "aws_s3_bucket" "tfstate" {
  bucket = "${local.prefix}-tfstate-${local.account_id}"

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_versioning" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.tfstate.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "tfstate" {
  bucket                  = aws_s3_bucket.tfstate.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.tfstate.arn, "${aws_s3_bucket.tfstate.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.tfstate]
}

resource "aws_s3_bucket_lifecycle_configuration" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id
  rule {
    id     = "expire-old-state-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 90
    }
  }
  depends_on = [aws_s3_bucket_versioning.tfstate]
}

######################################################################
# GitHub OIDC
######################################################################

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://${local.oidc_host}"
  client_id_list = ["sts.amazonaws.com"]
  # AWS validates GitHub's certificate chain itself; these are GitHub's
  # published thumbprints, kept for older SDK compatibility.
  thumbprint_list = [
    "6938fd4d98bab03faadb97b34396831e3780aea1",
    "1c58a3a8518e8759bf075b76b750d4f2df264fcd",
  ]
}

data "aws_iam_policy_document" "trust_plan" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.oidc_host}:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.oidc_host}:sub"
      values = [
        "${local.repo_sub}:pull_request",
        "${local.repo_sub}:ref:refs/heads/main",
      ]
    }
  }
}

data "aws_iam_policy_document" "trust_apply" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.oidc_host}:aud"
      values   = ["sts.amazonaws.com"]
    }
    # main branch only: pull requests can plan but never apply.
    condition {
      test     = "StringEquals"
      variable = "${local.oidc_host}:sub"
      values   = ["${local.repo_sub}:ref:refs/heads/main"]
    }
  }
}

######################################################################
# Shared statements: state access, and a PHI read guard.
# Neither pipeline role may read patient data, even though both can see
# the resources that hold it (HIPAA 164.312(a)(1) minimum necessary).
######################################################################

data "aws_iam_policy_document" "state_access" {
  statement {
    sid       = "StateBucketList"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.tfstate.arn]
  }
  statement {
    sid     = "StateObjectsAndLock"
    actions = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = [
      "${aws_s3_bucket.tfstate.arn}/${local.state_key}",
      "${aws_s3_bucket.tfstate.arn}/${local.state_key}.tflock",
    ]
  }
  statement {
    sid       = "StateKey"
    actions   = ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = [aws_kms_key.tfstate.arn]
  }
}

data "aws_iam_policy_document" "phi_guard" {
  statement {
    sid       = "DenyReadingPhiObjects"
    effect    = "Deny"
    actions   = ["s3:GetObject", "s3:GetObjectVersion"]
    resources = ["arn:aws:s3:::${local.prefix}-uploads-*/*"]
  }
  statement {
    sid       = "DenyReadingPhiRecords"
    effect    = "Deny"
    actions   = ["dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan", "dynamodb:ExportTableToPointInTime"]
    resources = ["arn:aws:dynamodb:*:${local.account_id}:table/${local.prefix}-submissions-*"]
  }
}

######################################################################
# Plan role — read-only
######################################################################

resource "aws_iam_role" "plan" {
  name                 = "${local.prefix}-gha-plan"
  assume_role_policy   = data.aws_iam_policy_document.trust_plan.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "plan_readonly" {
  role       = aws_iam_role.plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy" "plan" {
  name = "state-and-phi-guard"
  role = aws_iam_role.plan.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      jsondecode(data.aws_iam_policy_document.state_access.json).Statement,
      jsondecode(data.aws_iam_policy_document.phi_guard.json).Statement,
    )
  })
}

######################################################################
# Apply role — deploy rights limited to the services this workload uses
######################################################################

data "aws_iam_policy_document" "apply" {
  statement {
    sid = "WorkloadServices"
    actions = [
      "apigateway:*", "cloudtrail:*", "dynamodb:*", "ec2:*", "kms:*",
      "lambda:*", "logs:*", "s3:*", "sqs:*", "xray:*",
    ]
    resources = ["*"]
  }

  statement {
    sid = "WorkloadRolesOnly"
    actions = [
      "iam:CreateRole", "iam:DeleteRole", "iam:GetRole", "iam:UpdateRole",
      "iam:TagRole", "iam:UntagRole", "iam:UpdateAssumeRolePolicy", "iam:PassRole",
      "iam:PutRolePolicy", "iam:GetRolePolicy", "iam:DeleteRolePolicy",
      "iam:ListRolePolicies", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole",
      "iam:AttachRolePolicy", "iam:DetachRolePolicy",
    ]
    resources = ["${local.role_prefix}*"]
  }

  # Block privilege escalation: workload roles may only get Lambda
  # execution policies attached, never Admin/PowerUser.
  statement {
    sid       = "DenyAttachingOtherManagedPolicies"
    effect    = "Deny"
    actions   = ["iam:AttachRolePolicy"]
    resources = ["*"]
    condition {
      test     = "ArnNotLike"
      variable = "iam:PolicyARN"
      values   = ["arn:aws:iam::aws:policy/service-role/AWSLambda*"]
    }
  }

  # The pipeline must not modify itself.
  statement {
    sid         = "DenyModifyingPipelineRoles"
    effect      = "Deny"
    not_actions = ["iam:GetRole", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies"]
    resources   = [aws_iam_role.plan.arn, "${local.role_prefix}gha-apply"]
  }

  statement {
    sid       = "ReadManagedPolicies"
    actions   = ["iam:GetPolicy", "iam:GetPolicyVersion"]
    resources = ["arn:aws:iam::aws:policy/*"]
  }

  # Never touch trails or state this pipeline doesn't own (e.g. the
  # organization's AccountTrail).
  statement {
    sid           = "DenyOtherTrails"
    effect        = "Deny"
    actions       = ["cloudtrail:DeleteTrail", "cloudtrail:StopLogging", "cloudtrail:UpdateTrail", "cloudtrail:PutEventSelectors"]
    not_resources = ["arn:aws:cloudtrail:*:${local.account_id}:trail/${local.prefix}-*"]
  }

  statement {
    sid       = "DenyStateBucketTampering"
    effect    = "Deny"
    actions   = ["s3:DeleteBucket", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutBucketVersioning", "s3:PutLifecycleConfiguration"]
    resources = [aws_s3_bucket.tfstate.arn]
  }

  statement {
    sid       = "DenyStateKeyTampering"
    effect    = "Deny"
    actions   = ["kms:ScheduleKeyDeletion", "kms:DisableKey", "kms:PutKeyPolicy", "kms:DisableKeyRotation", "kms:DeleteAlias", "kms:UpdateAlias"]
    resources = [aws_kms_key.tfstate.arn]
  }
}

resource "aws_iam_role" "apply" {
  name                 = "${local.prefix}-gha-apply"
  assume_role_policy   = data.aws_iam_policy_document.trust_apply.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "apply" {
  name   = "workload-deploy"
  role   = aws_iam_role.apply.id
  policy = data.aws_iam_policy_document.apply.json
}

resource "aws_iam_role_policy" "apply_state" {
  name = "state-and-phi-guard"
  role = aws_iam_role.apply.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      jsondecode(data.aws_iam_policy_document.state_access.json).Statement,
      jsondecode(data.aws_iam_policy_document.phi_guard.json).Statement,
    )
  })
}
