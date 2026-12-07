variable "owner" {
  description = "Owner tag value."
  type        = string
  default     = "mibo"
}

variable "cost_center" {
  description = "CostCenter tag value."
  type        = string
  default     = "portfolio"
}

variable "alert_emails" {
  description = "Alert email subscribers; set in an untracked terraform.tfvars."
  type        = list(string)
  default     = []
}

variable "playbook_dry_run" {
  description = "D8 / FR5: keep true until dry-run evidence has been reviewed."
  type        = bool
  default     = true
}

variable "allowlisted_buckets" {
  description = "D8: buckets allowed to stay public (each also needs the tag sentinelops:allow-public=true)."
  type        = list(string)
  default     = []
}

variable "evidence_force_destroy" {
  description = "Same-day teardown only: let destroy delete the non-empty evidence bucket."
  type        = bool
  default     = false
}

variable "demo_target_bucket" {
  description = "Create a private test bucket for the scripted DeleteBucketPublicAccessBlock run (docs/runbook-deploy.md)."
  type        = bool
  default     = false
}
