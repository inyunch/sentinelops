output "trail_arn" {
  description = "ARN of the trail."
  value       = aws_cloudtrail.this.arn
}

output "bucket_name" {
  description = "Log bucket."
  value       = aws_s3_bucket.trail.id
}

output "key_arn" {
  description = "CMK for the log files."
  value       = aws_kms_key.trail.arn
}
