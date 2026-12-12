# METADATA
# title: GAP-08 — API Gateway access logging and throttling
# description: >
#   Every API Gateway v2 stage must send access logs to a log destination and
#   set default route throttling. WAF cannot be attached to HTTP APIs; that
#   residual risk is documented in the OSCAL component, not enforced here.
# custom:
#   gap: GAP-08
#   framework: hipaa
#   controls:
#     - "164.312(b)"
#   severity: high
#   remediation: >
#     Add access_log_settings with destination_arn pointing at a KMS-encrypted CloudWatch log group, and default_route_settings with throttling_burst_limit and throttling_rate_limit greater than 0.
package compliance.hipaa.gap08_api_logging

import rego.v1

import data.lib.terraform as tf

deny contains msg if {
	some s in tf.resources("aws_apigatewayv2_stage")
	not tf.config(s).expressions.access_log_settings[0].destination_arn
	msg := sprintf("GAP-08 [HIPAA 164.312(b)] %s: no access logging", [s.address])
}

deny contains msg if {
	some s in tf.resources("aws_apigatewayv2_stage")
	not throttled(s)
	msg := sprintf("GAP-08 [HIPAA 164.312(b)] %s: no default route throttling", [s.address])
}

throttled(s) if {
	some r in s.change.after.default_route_settings
	r.throttling_burst_limit > 0
	r.throttling_rate_limit > 0
}
