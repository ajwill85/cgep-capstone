# Unit tests for GAP-03: S3 buckets deny requests not made over TLS.
# Run: opa test ./policies
package tests.gap03

import rego.v1

import data.compliance.hipaa.gap03_s3_tls as p
import data.tests.fixtures as f

test_pass_governed_plan if {
	count(p.deny) == 0 with input as f.governed
	count(p.warn) == 0 with input as f.governed
}

test_fail_original_starter if count(p.deny) == 1 with input as f.starter

test_fail_policy_without_tls_deny if {
	count(p.deny) == 1 with input as f.governed_with({"bucket_policy_rc": f.bucket_policy_rc(f.no_tls_policy)})
}

test_warn_not_fail_when_policy_unknown_at_plan_time if {
	inp := f.governed_with({"bucket_policy_rc": f.bucket_policy_unknown_rc})
	count(p.deny) == 0 with input as inp
	count(p.warn) == 1 with input as inp
}

test_deny_message_cites_control if {
	some msg in p.deny with input as f.starter
	contains(msg, "164.312(e)(1)")
}
