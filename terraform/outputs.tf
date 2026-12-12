output "api_url" {
  value       = "${aws_apigatewayv2_api.intake.api_endpoint}/intake"
  description = "POST /intake endpoint."
}

output "intake_table" {
  value       = aws_dynamodb_table.intake.name
  description = "DynamoDB table holding patient submissions."
}

output "uploads_bucket" {
  value       = aws_s3_bucket.uploads.id
  description = "S3 bucket where intake attachments land."
}

output "lambda_function_name" {
  value = aws_lambda_function.intake.function_name
}

output "vpc_id" {
  value = aws_vpc.main.id
}

output "private_subnet_ids" {
  value = aws_subnet.private[*].id
}

output "evidence_vault_bucket" {
  value       = aws_s3_bucket.evidence_vault.id
  description = "Object Lock bucket for CloudTrail logs and signed pipeline evidence."
}

output "cloudtrail_arn" {
  value = aws_cloudtrail.main.arn
}

output "phi_kms_key_arn" {
  value = aws_kms_key.phi.arn
}

output "audit_kms_key_arn" {
  value = aws_kms_key.audit.arn
}

output "cloudtrail_bucket" {
  value       = aws_s3_bucket.cloudtrail_logs.id
  description = "Dedicated bucket receiving CloudTrail logs."
}
