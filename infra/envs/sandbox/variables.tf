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
