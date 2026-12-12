variable "aws_region" {
  type        = string
  description = "AWS region for the starter."
  default     = "us-east-1"
}

######################################################################
# GRC baseline settings
######################################################################

variable "evidence_lock_mode" {
  type        = string
  description = "Object Lock mode for the evidence vault. GOVERNANCE for sandbox; COMPLIANCE for production."
  default     = "GOVERNANCE"
  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.evidence_lock_mode)
    error_message = "evidence_lock_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "evidence_retention_days" {
  type        = number
  description = "Default Object Lock retention for evidence. 14 days keeps bundles locked through grading. Production: 2190 (6 years, HIPAA 164.316(b)(2))."
  default     = 14
}

variable "evidence_force_destroy" {
  type        = bool
  description = "Let terraform destroy empty the evidence vault. True only for sandbox teardown."
  default     = true
}

variable "log_retention_days" {
  type        = number
  description = "Retention for CloudWatch access logs."
  default     = 365
}

variable "lambda_reserved_concurrency" {
  type        = number
  description = "Reserved concurrency for the intake Lambda. Set -1 (unreserved) in new accounts whose concurrency limit is 10."
  default     = 10
}

variable "api_throttle_burst" {
  type        = number
  description = "API Gateway default route burst limit."
  default     = 50
}

variable "api_throttle_rate" {
  type        = number
  description = "API Gateway default route steady-state requests per second."
  default     = 25
}
