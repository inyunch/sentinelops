output "rule_names" {
  description = "Deployed EventBridge rule names, by detection id."
  value       = { for k, r in aws_cloudwatch_event_rule.detection : k => r.name }
}

output "rule_arns" {
  description = "Deployed EventBridge rule ARNs, by detection id (playbook invoke permissions are scoped to these)."
  value       = { for k, r in aws_cloudwatch_event_rule.detection : k => r.arn }
}
