variable "name" {
  description = "Name prefix for the budget."
  type        = string
}

variable "limit_usd" {
  description = "Monthly cost cap in USD (D7)."
  type        = number
  default     = 30
}

variable "actual_thresholds_percent" {
  description = "Alert when actual spend passes these percentages of the cap."
  type        = list(number)
  default     = [50, 80, 100]
}

variable "sns_topic_arn" {
  description = "Topic that receives budget alerts."
  type        = string
}

variable "tags" {
  description = "Common tags: Project, Owner, Env, CostCenter."
  type        = map(string)
}
