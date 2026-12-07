output "function_name" {
  description = "Playbook Lambda name (watched by detections/lambda-playbook-modified)."
  value       = aws_lambda_function.playbook.function_name
}

output "evidence_bucket" {
  description = "Bucket holding before-state evidence."
  value       = aws_s3_bucket.evidence.bucket
}

output "role_arn" {
  description = "Playbook execution role."
  value       = aws_iam_role.playbook.arn
}

output "key_arn" {
  description = "Playbook CMK (also encrypts the optional demo target bucket)."
  value       = aws_kms_key.playbook.arn
}
