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

output "evidence_bucket" {
  description = "Where the playbook writes before-state evidence."
  value       = module.playbook_s3.evidence_bucket
}

output "demo_target_bucket" {
  description = "Test bucket for the scripted run (empty when demo_target_bucket = false)."
  value       = one(aws_s3_bucket.demo_target[*].bucket)
}

output "cloudtrail_trail_arn" {
  description = "Trail that feeds CloudTrail API events to EventBridge (issue #5)."
  value       = module.cloudtrail.trail_arn
}
