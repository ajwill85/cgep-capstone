# Unit tests for GAP-04: S3 buckets have versioning enabled.
# Run: opa test ./policies
package tests.gap04

import rego.v1

import data.compliance.hipaa.gap04_s3_versioning as p
import data.tests.fixtures as f

test_pass_governed_plan if count(p.deny) == 0 with input as f.governed

test_fail_original_starter if count(p.deny) == 1 with input as f.starter

test_fail_versioning_suspended if {
	count(p.deny) == 1 with input as f.governed_with({"versioning_rc": f.versioning_rc("Suspended")})
}

test_deny_message_cites_control if {
	some msg in p.deny with input as f.starter
	contains(msg, "164.308(a)(7)")
}
