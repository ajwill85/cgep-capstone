variable "aws_region" {
  type    = string
  default = "us-east-1"
}

variable "github_repo" {
  type        = string
  description = "owner/name of the GitHub repository allowed to assume the pipeline roles."
  default     = "ajwill85/cgep-capstone"
}
