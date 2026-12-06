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

module "playbook_s3" {
  source              = "../../modules/playbook_s3"
  name                = local.name
  account_id          = data.aws_caller_identity.current.account_id
  region              = "us-east-1"
  rule_name           = module.detections.rule_names["s3-block-public-access-removed"]
  rule_arn            = module.detections.rule_arns["s3-block-public-access-removed"]
  source_file         = "${path.root}/../../../src/sentinelops/playbooks/s3_public_access.py"
  dry_run             = var.playbook_dry_run
  allowlisted_buckets = var.allowlisted_buckets
  tags                = local.common_tags
}
