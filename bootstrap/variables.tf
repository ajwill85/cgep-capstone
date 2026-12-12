variable "aws_region" {
  type    = string
  default = "us-east-1"
}

variable "github_sub_prefix" {
  type        = string
  description = <<-EOT
    The OIDC `sub` claim prefix GitHub issues for the repository allowed to
    assume the pipeline roles. This repo uses GitHub's immutable subject
    format (owner and repo IDs embedded), so a deleted-and-recreated or
    renamed repo with the same name cannot assume these roles. Look it up with:
      gh api repos/<owner>/<repo>/actions/oidc/customization/sub --jq .sub_claim_prefix
  EOT
  default     = "repo:ajwill85@222525905/cgep-capstone@1485381484"
}
