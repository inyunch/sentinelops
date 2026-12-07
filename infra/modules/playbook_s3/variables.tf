variable "name" {
  description = "Name prefix."
  type        = string
}

variable "account_id" {
  description = "The account the playbook protects (EXPECTED_ACCOUNT_ID; scopes bucket actions)."
  type        = string
}

variable "region" {
  description = "Region (D4: us-east-1 only)."
  type        = string
}

variable "rule_name" {
  description = "EventBridge rule that invokes the playbook (detections/s3-block-public-access-removed)."
  type        = string
}

variable "rule_arn" {
  description = "ARN of that rule; the Lambda invoke permission is limited to it."
  type        = string
}

variable "source_file" {
  description = "Path to src/sentinelops/playbooks/s3_public_access.py."
  type        = string
}

variable "dry_run" {
  description = "D8 / FR5: the playbook starts in dry-run. Set false only after reviewing dry-run evidence."
  type        = bool
  default     = true
}

variable "allowlisted_buckets" {
  description = "D8: buckets that may stay public. Each must ALSO carry the tag sentinelops:allow-public=true."
  type        = list(string)
  default     = []
}

variable "tags" {
  description = "Common tags: Project, Owner, Env, CostCenter."
  type        = map(string)
}

variable "evidence_force_destroy" {
  description = "Allow terraform destroy to delete a non-empty evidence bucket. Keep false; set true only for a same-day teardown (docs/runbook-deploy.md)."
  type        = bool
  default     = false
}
