# Unit tests for GAP-01: S3 buckets encrypted with a customer-managed KMS key.
# Run: opa test ./policies
package tests.gap01

import rego.v1

import data.compliance.hipaa.gap01_s3_kms as p
import data.tests.fixtures as f

test_pass_governed_plan if count(p.deny) == 0 with input as f.governed

test_fail_original_starter if count(p.deny) == 1 with input as f.starter

test_fail_sse_kms_with_aws_managed_key if {
	count(p.deny) == 1 with input as f.governed_with({"sse_cfg": f.sse_cfg_without_key})
}

test_fail_sse_s3 if {
	count(p.deny) == 1 with input as f.governed_with({"sse_rc": f.sse_rc("AES256")})
}

test_deny_message_cites_control if {
	some msg in p.deny with input as f.starter
	contains(msg, "164.312(a)(2)(iv)")
}
