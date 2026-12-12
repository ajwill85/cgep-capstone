# Unit tests for GAP-08: API Gateway access logging and throttling.
# Run: opa test ./policies
package tests.gap08

import rego.v1

import data.compliance.hipaa.gap08_api_logging as p
import data.tests.fixtures as f

test_pass_governed_plan if count(p.deny) == 0 with input as f.governed

test_fail_original_starter_both if count(p.deny) == 2 with input as f.starter

test_fail_no_access_logging if {
	count(p.deny) == 1 with input as f.governed_with({"stage_cfg": f.stage_cfg_no_logging})
}

test_fail_no_throttling if {
	count(p.deny) == 1 with input as f.governed_with({"stage_rc": f.stage_rc(0, 0)})
}

test_deny_message_cites_control if {
	some msg in p.deny with input as f.starter
	contains(msg, "164.312(b)")
}
