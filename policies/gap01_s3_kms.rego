# METADATA
# title: GAP-01 — S3 buckets encrypted with a customer-managed KMS key
# description: >
#   Every S3 bucket must default to SSE-KMS with an explicitly referenced
#   customer-managed key. SSE-S3, or SSE-KMS with the AWS-managed aws/s3 key,
#   leaves PHI keys outside Acme's custody.
# custom:
#   gap: GAP-01
#   framework: hipaa
#   controls:
#     - "164.312(a)(2)(iv)"
#   severity: high
#   remediation: >
#     Add aws_s3_bucket_server_side_encryption_configuration for the bucket with sse_algorithm = "aws:kms" and kms_master_key_id set to a customer-managed key (e.g. aws_kms_key.phi.arn).
package compliance.hipaa.gap01_s3_kms

import rego.v1

import data.lib.terraform as tf

deny contains msg if {
	some b in tf.resources("aws_s3_bucket")
	not cmk_encrypted(b)
	msg := sprintf(
		"GAP-01 [HIPAA 164.312(a)(2)(iv)] %s: no default SSE-KMS encryption with a customer-managed key",
		[b.address],
	)
}

cmk_encrypted(b) if {
	some sse in tf.attached("aws_s3_bucket_server_side_encryption_configuration", b)
	some rule in sse.change.after.rule
	some d in rule.apply_server_side_encryption_by_default
	d.sse_algorithm in {"aws:kms", "aws:kms:dsse"}

	# kms_master_key_id must be set; without it S3 uses the AWS-managed key.
	tf.config(sse).expressions.rule[0].apply_server_side_encryption_by_default[0].kms_master_key_id
}
