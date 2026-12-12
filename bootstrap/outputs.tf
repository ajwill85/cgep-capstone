output "state_bucket" {
  value = aws_s3_bucket.tfstate.id
}

output "state_key" {
  value = local.state_key
}

output "plan_role_arn" {
  value = aws_iam_role.plan.arn
}

output "apply_role_arn" {
  value = aws_iam_role.apply.arn
}
