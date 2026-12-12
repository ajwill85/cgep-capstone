# Unit tests for GAP-05: Lambda functions run inside the VPC on private subnets.
# Run: opa test ./policies
package tests.gap05

import rego.v1

import data.compliance.hipaa.gap05_lambda_vpc as p
import data.tests.fixtures as f

test_pass_governed_plan if count(p.deny) == 0 with input as f.governed

test_fail_original_starter if count(p.deny) == 1 with input as f.starter

test_fail_public_subnet if {
	count(p.deny) == 1 with input as f.governed_with({"lambda_cfg": f.lambda_cfg("aws_subnet.public")})
}

test_deny_message_cites_control if {
	some msg in p.deny with input as f.starter
	contains(msg, "164.312(e)(1)")
}
