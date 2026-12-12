# Unit tests for GAP-06: Lambda tracing, dead-letter queue and concurrency cap.
# Run: opa test ./policies
package tests.gap06

import rego.v1

import data.compliance.hipaa.gap06_lambda_resilience as p
import data.tests.fixtures as f

test_pass_governed_plan if count(p.deny) == 0 with input as f.governed

test_fail_original_starter_all_three if count(p.deny) == 3 with input as f.starter

test_fail_tracing_passthrough if {
	count(p.deny) == 1 with input as f.governed_with({"lambda_rc": f.lambda_rc("PassThrough", 10)})
}

test_fail_unreserved_concurrency if {
	count(p.deny) == 1 with input as f.governed_with({"lambda_rc": f.lambda_rc("Active", -1)})
}

test_deny_message_cites_control if {
	some msg in p.deny with input as f.starter
	contains(msg, "164.308(a)(1)(ii)(D)")
}
