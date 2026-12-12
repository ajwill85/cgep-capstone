# METADATA
# title: GAP-06 — Lambda tracing, dead-letter queue and concurrency cap
# description: >
#   Every Lambda function must have active X-Ray tracing, a dead-letter queue
#   and reserved concurrency. GAPS.md lists no HIPAA control for this gap; it is
#   mapped to information system activity review because failed PHI writes must
#   be visible for review rather than silently lost.
# custom:
#   gap: GAP-06
#   framework: hipaa
#   controls:
#     - "164.308(a)(1)(ii)(D)"
#   severity: medium
#   remediation: >
#     Set tracing_config.mode = "Active", add dead_letter_config.target_arn (e.g. aws_sqs_queue.intake_dlq.arn), and set reserved_concurrent_executions >= 0.
package compliance.hipaa.gap06_lambda_resilience

import rego.v1

import data.lib.terraform as tf

deny contains msg if {
	some f in tf.resources("aws_lambda_function")
	not tracing_active(f)
	msg := sprintf("GAP-06 [HIPAA 164.308(a)(1)(ii)(D)] %s: X-Ray tracing is not Active", [f.address])
}

deny contains msg if {
	some f in tf.resources("aws_lambda_function")
	not tf.config(f).expressions.dead_letter_config[0].target_arn
	msg := sprintf("GAP-06 [HIPAA 164.308(a)(1)(ii)(D)] %s: no dead-letter queue", [f.address])
}

deny contains msg if {
	some f in tf.resources("aws_lambda_function")
	not concurrency_reserved(f)
	msg := sprintf("GAP-06 [HIPAA 164.308(a)(1)(ii)(D)] %s: no reserved concurrency", [f.address])
}

tracing_active(f) if {
	some t in f.change.after.tracing_config
	t.mode == "Active"
}

concurrency_reserved(f) if f.change.after.reserved_concurrent_executions >= 0

concurrency_reserved(f) if f.change.after_unknown.reserved_concurrent_executions == true
