output "alert_topic_arn" {
  description = "SNS topic for budget and detection alerts."
  value       = module.alerts.topic_arn
}

output "detection_rules" {
  description = "EventBridge rule names by detection id."
  value       = module.detections.rule_names
}

output "playbook_function_name" {
  description = "S3 Block Public Access playbook Lambda."
  value       = module.playbook_s3.function_name
}
