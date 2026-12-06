######################################################################
# Gap remediations that need new resources.
# In-block fixes (GAP-02, GAP-05, GAP-06, GAP-07, GAP-08) are made in
# main.tf; each is marked "FIXED" there.
######################################################################

######################################################################
# GAP-01 — SSE-KMS with the customer PHI key on the uploads bucket.
# HIPAA 164.312(a)(2)(iv)
######################################################################

resource "aws_s3_bucket_server_side_encryption_configuration" "uploads" {
  bucket = aws_s3_bucket.uploads.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.phi.arn
    }
    bucket_key_enabled = true
  }
}

# Defense in depth: pin the public-access block rather than relying on
# the AWS account default.
resource "aws_s3_bucket_public_access_block" "uploads" {
  bucket                  = aws_s3_bucket.uploads.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

######################################################################
# GAP-03 — Deny any request to the uploads bucket that is not over TLS.
# HIPAA 164.312(e)(1)
######################################################################

resource "aws_s3_bucket_policy" "uploads" {
  bucket = aws_s3_bucket.uploads.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.uploads.arn, "${aws_s3_bucket.uploads.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })

  depends_on = [aws_s3_bucket_public_access_block.uploads]
}

######################################################################
# GAP-04 — Versioning so PHI overwrites and deletes are recoverable.
# HIPAA 164.308(a)(7)(ii)(A) data backup plan
######################################################################

resource "aws_s3_bucket_versioning" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  versioning_configuration {
    status = "Enabled"
  }
}

######################################################################
# GAP-05 — Network path for the Lambda once it runs inside the VPC.
# Private subnets get their own route table with gateway endpoints for
# S3 and DynamoDB, so PHI never leaves the AWS network and no NAT
# gateway is needed. The security group allows HTTPS egress only to
# those two endpoints.
# HIPAA 164.312(e)(1)
######################################################################

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "${local.name_prefix}-private-rt" }
}

resource "aws_route_table_association" "private" {
  count          = 2
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${local.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
  tags              = { Name = "${local.name_prefix}-s3-endpoint" }
}

resource "aws_vpc_endpoint" "dynamodb" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${local.region}.dynamodb"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
  tags              = { Name = "${local.name_prefix}-dynamodb-endpoint" }
}

resource "aws_security_group" "lambda" {
  name        = "${local.name_prefix}-lambda-${local.suffix}"
  description = "Intake Lambda: HTTPS egress to S3 and DynamoDB gateway endpoints only"
  vpc_id      = aws_vpc.main.id

  egress {
    description     = "HTTPS to S3 and DynamoDB via gateway endpoints"
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    prefix_list_ids = [aws_vpc_endpoint.s3.prefix_list_id, aws_vpc_endpoint.dynamodb.prefix_list_id]
  }

  tags = { Name = "${local.name_prefix}-lambda-sg" }
}

######################################################################
# GAP-06 — Dead-letter queue for failed async invocations.
# Not mapped to a HIPAA control in GAPS.md. Mapped here to
# 164.308(a)(1)(ii)(D) information system activity review, because
# failed PHI writes must be visible for review rather than silently lost.
######################################################################

resource "aws_sqs_queue" "intake_dlq" {
  name                      = "${local.name_prefix}-dlq-${local.suffix}"
  message_retention_seconds = 1209600 # 14 days
  kms_master_key_id         = aws_kms_key.phi.arn
}

######################################################################
# GAP-08 — API Gateway access-log destination.
# HIPAA 164.312(b)
######################################################################

resource "aws_cloudwatch_log_group" "api_access" {
  name              = "/aws/apigateway/${local.name_prefix}-${local.suffix}/access"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.audit.arn
}
