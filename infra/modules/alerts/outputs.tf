output "topic_arn" {
  description = "SNS topic that receives budget and detection alerts."
  value       = aws_sns_topic.alerts.arn
}
