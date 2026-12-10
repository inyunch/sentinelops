data "aws_caller_identity" "current" {}

locals {
  name = "sentinelops"
  common_tags = {
    Project    = "SentinelOps"
    Owner      = var.owner
    Env        = "sandbox"
    CostCenter = var.cost_center
  }
}

module "alerts" {
  source       = "../../modules/alerts"
  name         = local.name
  alert_emails = var.alert_emails
  tags         = local.common_tags
}

module "budget" {
  source        = "../../modules/budget"
  name          = local.name
  limit_usd     = 30
  sns_topic_arn = module.alerts.topic_arn
  tags          = local.common_tags
}

module "detections" {
  source         = "../../modules/detections"
  name           = local.name
  detections_dir = "${path.root}/../../../detections"
  account_id     = data.aws_caller_identity.current.account_id
  sns_topic_arn  = module.alerts.topic_arn
  tags           = local.common_tags
}

# Issue #5: without a trail, EventBridge gets no "AWS API Call via CloudTrail" events.
module "cloudtrail" {
  source        = "../../modules/cloudtrail"
  name          = local.name
  account_id    = data.aws_caller_identity.current.account_id
  region        = "us-east-1"
  force_destroy = var.evidence_force_destroy
  tags          = local.common_tags
}

module "playbook_s3" {
  source                 = "../../modules/playbook_s3"
  name                   = local.name
  account_id             = data.aws_caller_identity.current.account_id
  region                 = "us-east-1"
  rule_name              = module.detections.rule_names["s3-block-public-access-removed"]
  rule_arn               = module.detections.rule_arns["s3-block-public-access-removed"]
  source_file            = "${path.root}/../../../src/sentinelops/playbooks/s3_public_access.py"
  dry_run                = var.playbook_dry_run
  allowlisted_buckets    = var.allowlisted_buckets
  evidence_force_destroy = var.evidence_force_destroy
  tags                   = local.common_tags
}

# Optional target for the scripted attack (D10 item 1): private, CMK-encrypted, Block Public Access on.
# The runbook deletes its Block Public Access and times the playbook putting it back. Destroyed the same day.
resource "aws_s3_bucket" "demo_target" {
  #checkov:skip=CKV_AWS_18:Short-lived test bucket, destroyed the same day (docs/runbook-deploy.md)
  #checkov:skip=CKV_AWS_144:Single Region by decision (D4, ADR-0004)
  #checkov:skip=CKV2_AWS_62:No consumer for object notifications on a test bucket
  count         = var.demo_target_bucket ? 1 : 0
  bucket        = "${local.name}-demo-target-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "demo_target" {
  count                   = var.demo_target_bucket ? 1 : 0
  bucket                  = aws_s3_bucket.demo_target[0].id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "demo_target" {
  count  = var.demo_target_bucket ? 1 : 0
  bucket = aws_s3_bucket.demo_target[0].id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "demo_target" {
  count  = var.demo_target_bucket ? 1 : 0
  bucket = aws_s3_bucket.demo_target[0].id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = module.playbook_s3.key_arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "demo_target" {
  count  = var.demo_target_bucket ? 1 : 0
  bucket = aws_s3_bucket.demo_target[0].id
  rule {
    id     = "expire"
    status = "Enabled"
    filter {}
    expiration {
      days = 1
    }
    noncurrent_version_expiration {
      noncurrent_days = 1
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}
