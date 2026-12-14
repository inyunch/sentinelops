# S3 Block Public Access playbook (D8: auto-remediate, dry-run first). Decisions: ADR-0008.
# The role grants exactly the S3 calls the code makes; tests/test_playbook_iam.py keeps the two in step.

locals {
  function_name = "${var.name}-playbook-s3-public-access" # detections/lambda-playbook-modified watches this prefix
  evidence_arn  = "arn:aws:s3:::${aws_s3_bucket.evidence.bucket}"
  log_group_arn = "arn:aws:logs:${var.region}:${var.account_id}:log-group:/aws/lambda/${local.function_name}"
  function_arn  = "arn:aws:lambda:${var.region}:${var.account_id}:function:${local.function_name}"
}

# ---------- Customer-managed key: evidence, logs, dead-letter queue, Lambda environment ----------

data "aws_iam_policy_document" "key" {
  # In a key policy, Resource "*" means "this key" (the only allowed value). See ADR-0007.
  #checkov:skip=CKV_AWS_109:Key policy, not an IAM policy; Resource "*" is this key only (ADR-0007)
  #checkov:skip=CKV_AWS_111:Key policy, not an IAM policy; Resource "*" is this key only (ADR-0007)
  #checkov:skip=CKV_AWS_356:Key policy, not an IAM policy; Resource "*" is this key only (ADR-0007)
  statement {
    sid       = "AccountAdmin"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.account_id}:root"]
    }
  }
  statement {
    sid       = "CloudWatchLogsForThePlaybookLogGroup"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncryptFrom", "kms:ReEncryptTo", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.${var.region}.amazonaws.com"]
    }
    condition {
      test     = "ArnEquals"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = [local.log_group_arn]
    }
  }
}

resource "aws_kms_key" "playbook" {
  description             = "SentinelOps S3 playbook: evidence, logs, DLQ, environment"
  enable_key_rotation     = true
  deletion_window_in_days = 7
  policy                  = data.aws_iam_policy_document.key.json
  tags                    = var.tags
}

resource "aws_kms_alias" "playbook" {
  name          = "alias/${var.name}-playbook-s3"
  target_key_id = aws_kms_key.playbook.key_id
}

# ---------- Evidence bucket: private, versioned, CMK, TLS only ----------

resource "aws_s3_bucket" "evidence" {
  #checkov:skip=CKV_AWS_18:Server access logs go to Log Archive in phase 2 (D1). Until then object reads and writes are not logged (the trail has no data events; docs/wa-review.md SEC-2)
  #checkov:skip=CKV_AWS_144:Single Region by decision (D4, ADR-0004); no cross-Region replication
  #checkov:skip=CKV2_AWS_62:No consumer for object notifications; the playbook's own logs record every write
  bucket        = "${var.name}-evidence-${var.account_id}"
  force_destroy = var.evidence_force_destroy
  tags          = var.tags
}

resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket                  = aws_s3_bucket.evidence.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.playbook.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    id     = "tidy"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 90
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

data "aws_iam_policy_document" "evidence_bucket" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [local.evidence_arn, "${local.evidence_arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  policy = data.aws_iam_policy_document.evidence_bucket.json
}

# ---------- Logs and dead-letter queue ----------

resource "aws_cloudwatch_log_group" "playbook" {
  name              = "/aws/lambda/${local.function_name}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.playbook.arn
  tags              = var.tags
}

resource "aws_sqs_queue" "dlq" {
  name                      = "${local.function_name}-dlq"
  kms_master_key_id         = aws_kms_key.playbook.arn
  message_retention_seconds = 1209600
  tags                      = var.tags
}

# ---------- Execution role: exactly what the code calls ----------

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
}

resource "aws_iam_role" "playbook" {
  name               = "${local.function_name}-role"
  assume_role_policy = data.aws_iam_policy_document.assume.json
  tags               = var.tags
}

data "aws_iam_policy_document" "playbook" {
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${local.log_group_arn}:*"]
    # Only calls made by the playbook function itself (Lambda sets this key; see ADR-0008).
    condition {
      test     = "ArnEquals"
      variable = "lambda:SourceFunctionArn"
      values   = [local.function_arn]
    }
  }
  statement {
    sid       = "EvidenceObjects"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:GetObjectTagging", "s3:PutObjectTagging"]
    resources = ["${local.evidence_arn}/evidence/s3-public-access/*"]
    # Only calls made by the playbook function itself (Lambda sets this key; see ADR-0008).
    condition {
      test     = "ArnEquals"
      variable = "lambda:SourceFunctionArn"
      values   = [local.function_arn]
    }
  }
  statement {
    # Without ListBucket, S3 answers HeadObject on a missing key with 403 instead of 404, and the playbook
    # fails on every new event (first sandbox deploy, 2026-12-10). No s3:prefix condition: HeadObject's
    # request carries no prefix, so a prefix-conditioned grant would never apply. Evidence bucket only.
    sid       = "EvidenceList"
    actions   = ["s3:ListBucket"]
    resources = [local.evidence_arn]
    # Only calls made by the playbook function itself (Lambda sets this key; see ADR-0008).
    condition {
      test     = "ArnEquals"
      variable = "lambda:SourceFunctionArn"
      values   = [local.function_arn]
    }
  }
  statement {
    # Any bucket can lose its Block Public Access, so the bucket ARN cannot be listed in advance (ADR-0008).
    # s3:ResourceAccount limits these three actions to buckets this account owns.
    sid       = "TargetBuckets"
    actions   = ["s3:GetBucketPublicAccessBlock", "s3:PutBucketPublicAccessBlock", "s3:GetBucketTagging"]
    resources = ["arn:aws:s3:::*"]
    condition {
      test     = "StringEquals"
      variable = "s3:ResourceAccount"
      values   = [var.account_id]
    }
    # Only calls made by the playbook function itself (Lambda sets this key; see ADR-0008).
    condition {
      test     = "ArnEquals"
      variable = "lambda:SourceFunctionArn"
      values   = [local.function_arn]
    }
  }
  statement {
    # No lambda:SourceFunctionArn here: Lambda's own KMS (environment) and SQS (DLQ) calls do not carry it.
    sid       = "PlaybookKey"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [aws_kms_key.playbook.arn]
  }
  statement {
    sid       = "DeadLetter"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.dlq.arn]
  }
}

resource "aws_iam_role_policy" "playbook" {
  name   = "least-privilege"
  role   = aws_iam_role.playbook.id
  policy = data.aws_iam_policy_document.playbook.json
}

# ---------- Function ----------

data "archive_file" "playbook" {
  type        = "zip"
  source_file = var.source_file
  output_path = "${path.module}/.build/s3_public_access.zip"
}

resource "aws_lambda_function" "playbook" {
  #checkov:skip=CKV_AWS_117:No VPC in the sandbox yet; the function calls only S3 APIs (ADR-0008)
  #checkov:skip=CKV_AWS_272:Code signing deferred: code is built from the reviewed repo by CI (ADR-0008)
  #checkov:skip=CKV_AWS_50:X-Ray would add xray:Put* to the role for little value on a one-call function (ADR-0008)
  #checkov:skip=CKV_AWS_115:New accounts have a concurrency quota of 10, which leaves nothing to reserve (ADR-0008)
  function_name    = local.function_name
  role             = aws_iam_role.playbook.arn
  runtime          = "python3.12"
  handler          = "s3_public_access.handler"
  filename         = data.archive_file.playbook.output_path
  source_code_hash = data.archive_file.playbook.output_base64sha256
  timeout          = 30
  memory_size      = 128
  kms_key_arn      = aws_kms_key.playbook.arn

  environment {
    variables = {
      DRY_RUN             = var.dry_run ? "true" : "false"
      EVIDENCE_BUCKET     = aws_s3_bucket.evidence.bucket
      EVIDENCE_KMS_KEY_ID = aws_kms_key.playbook.arn
      EXPECTED_ACCOUNT_ID = var.account_id
      ALLOWLISTED_BUCKETS = join(",", var.allowlisted_buckets)
    }
  }

  dead_letter_config {
    target_arn = aws_sqs_queue.dlq.arn
  }

  tags       = var.tags
  depends_on = [aws_cloudwatch_log_group.playbook, aws_iam_role_policy.playbook]
}

# ---------- Trigger: only the Block Public Access rule may invoke it ----------

resource "aws_lambda_permission" "eventbridge" {
  statement_id   = "AllowBlockPublicAccessRule"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.playbook.function_name
  principal      = "events.amazonaws.com"
  source_arn     = var.rule_arn
  source_account = var.account_id
}

resource "aws_cloudwatch_event_target" "playbook" {
  rule = var.rule_name
  arn  = aws_lambda_function.playbook.arn
  retry_policy {
    maximum_event_age_in_seconds = 3600
    maximum_retry_attempts       = 10
  }
}
