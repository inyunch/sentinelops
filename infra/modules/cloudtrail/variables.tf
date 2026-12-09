variable "name" {
  description = "Name prefix."
  type        = string
}

variable "account_id" {
  description = "Account the trail records."
  type        = string
}

variable "region" {
  description = "Region (D4: us-east-1 only)."
  type        = string
}

variable "force_destroy" {
  description = "Same-day teardown only: let destroy delete the non-empty log bucket."
  type        = bool
  default     = false
}

variable "retention_days" {
  description = "Days to keep log files (sandbox POC: short)."
  type        = number
  default     = 7
}

variable "tags" {
  description = "Tags."
  type        = map(string)
  default     = {}
}
