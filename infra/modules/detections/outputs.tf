output "rule_names" {
  description = "Deployed EventBridge rule names, by detection id."
  value       = { for k, r in aws_cloudwatch_event_rule.detection : k => r.name }
}
