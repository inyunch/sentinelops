variable "name" {
  description = "Name prefix for the topic and key alias."
  type        = string
}

variable "alert_emails" {
  description = "Email addresses subscribed to alerts. Keep real addresses in an untracked tfvars file."
  type        = list(string)
  default     = []
}

variable "tags" {
  description = "Common tags: Project, Owner, Env, CostCenter."
  type        = map(string)
}
