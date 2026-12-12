# METADATA
# title: GAP-05 — Lambda functions run inside the VPC on private subnets
# description: >
#   Every Lambda function must declare vpc_config with subnets and security
#   groups, and must not be placed in a public subnet.
# custom:
#   gap: GAP-05
#   framework: hipaa
#   controls:
#     - "164.312(e)(1)"
#   severity: high
#   remediation: >
#     Add vpc_config to the function with subnet_ids = aws_subnet.private[*].id and a restricted security group; never use the public subnets.
package compliance.hipaa.gap05_lambda_vpc

import rego.v1

import data.lib.terraform as tf

deny contains msg if {
	some f in tf.resources("aws_lambda_function")
	not in_vpc(f)
	msg := sprintf(
		"GAP-05 [HIPAA 164.312(e)(1)] %s: not attached to the VPC (no vpc_config with subnets and security groups)",
		[f.address],
	)
}

deny contains msg if {
	some f in tf.resources("aws_lambda_function")
	some ref in tf.config(f).expressions.vpc_config[0].subnet_ids.references
	startswith(ref, "aws_subnet.public")
	msg := sprintf(
		"GAP-05 [HIPAA 164.312(e)(1)] %s: placed in a public subnet (%s); use the private subnets",
		[f.address, ref],
	)
}

in_vpc(f) if {
	v := tf.config(f).expressions.vpc_config[0]
	v.subnet_ids
	v.security_group_ids
}
