# Unit tests for GAP-02: DynamoDB tables encrypted with a customer-managed KMS key.
# Run: opa test ./policies
package tests.gap02

import rego.v1

import data.compliance.hipaa.gap02_dynamodb_cmk as p
import data.tests.fixtures as f

test_pass_governed_plan if count(p.deny) == 0 with input as f.governed

test_fail_original_starter if count(p.deny) == 1 with input as f.starter

test_fail_enabled_without_customer_key if {
	count(p.deny) == 1 with input as f.governed_with({"table_cfg": f.table_cfg_without_key})
}

test_deny_message_cites_control if {
	some msg in p.deny with input as f.starter
	contains(msg, "164.312(a)(2)(iv)")
}
