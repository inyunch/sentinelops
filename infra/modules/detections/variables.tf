variable "name" {
  description = "Name prefix for the EventBridge rules."
  type        = string
}

variable "detections_dir" {
  description = "Path to the detections/ folder (rule.yml + pattern.json per rule)."
  type        = string
}

variable "account_id" {
  description = "Account the rules run in; replaces the fixture account id in patterns."
  type        = string
}

variable "fixture_account_id" {
  description = "Placeholder account id used in fixtures and patterns."
  type        = string
  default     = "111122223333"
}

variable "sns_topic_arn" {
  description = "Topic that receives matched events (playbook Lambda targets come in phase 2)."
  type        = string
}

variable "tags" {
  description = "Common tags: Project, Owner, Env, CostCenter."
  type        = map(string)
}
