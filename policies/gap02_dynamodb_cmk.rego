# METADATA
# title: GAP-02 — DynamoDB tables encrypted with a customer-managed KMS key
# description: >
#   Every DynamoDB table must declare server_side_encryption with enabled = true
#   and an explicit kms_key_arn. Omitting the block leaves the table on the
#   AWS-owned key; enabled without kms_key_arn uses the AWS-managed key.
# custom:
#   gap: GAP-02
#   framework: hipaa
#   controls:
#     - "164.312(a)(2)(iv)"
#   severity: high
#   remediation: >
#     Add a server_side_encryption block to the table with enabled = true and kms_key_arn set to a customer-managed key (e.g. aws_kms_key.phi.arn).
package compliance.hipaa.gap02_dynamodb_cmk

import rego.v1

import data.lib.terraform as tf

deny contains msg if {
	some t in tf.resources("aws_dynamodb_table")
	not cmk_encrypted(t)
	msg := sprintf(
		"GAP-02 [HIPAA 164.312(a)(2)(iv)] %s: not encrypted with a customer-managed KMS key",
		[t.address],
	)
}

cmk_encrypted(t) if {
	sse := tf.config(t).expressions.server_side_encryption[0]
	sse.kms_key_arn
	enabled(t, sse)
}

enabled(_, sse) if sse.enabled.constant_value == true

enabled(t, _) if {
	some s in t.change.after.server_side_encryption
	s.enabled == true
}
