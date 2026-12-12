# METADATA
# title: GAP-07 — IAM policies grant least privilege
# description: >
#   No IAM policy may allow wildcard actions ("*" or "service:*") or use
#   NotAction in an Allow, and no role may attach a broad AWS-managed policy.
#   A policy whose text is unknown at plan time fails closed: least privilege
#   that cannot be verified is treated as not met.
# custom:
#   gap: GAP-07
#   framework: hipaa
#   controls:
#     - "164.312(a)(1)"
#   severity: high
#   remediation: >
#     Replace wildcard actions with the exact API calls the workload makes (e.g. dynamodb:PutItem, s3:PutObject) scoped to specific resource ARNs; remove NotAction allows and broad managed policies.
package compliance.hipaa.gap07_iam_least_privilege

import rego.v1

import data.lib.terraform as tf

policy_types := {"aws_iam_role_policy", "aws_iam_policy", "aws_iam_user_policy", "aws_iam_group_policy"}

policies := [p | some t in policy_types; some p in tf.resources(t)]

deny contains msg if {
	some p in policies
	some s in tf.as_array(tf.policy_doc(p).Statement)
	s.Effect == "Allow"
	some a in tf.as_array(s.Action)
	wildcard(a)
	msg := sprintf("GAP-07 [HIPAA 164.312(a)(1)] %s: allows wildcard action %q", [p.address, a])
}

deny contains msg if {
	some p in policies
	some s in tf.as_array(tf.policy_doc(p).Statement)
	s.Effect == "Allow"
	s.NotAction
	msg := sprintf("GAP-07 [HIPAA 164.312(a)(1)] %s: uses NotAction in an Allow statement", [p.address])
}

deny contains msg if {
	some p in policies
	tf.policy_unknown(p)
	msg := sprintf(
		"GAP-07 [HIPAA 164.312(a)(1)] %s: policy document unknown at plan time; least privilege cannot be verified (failing closed)",
		[p.address],
	)
}

deny contains msg if {
	some a in tf.resources("aws_iam_role_policy_attachment")
	regex.match(`(AdministratorAccess|PowerUserAccess|FullAccess)$`, a.change.after.policy_arn)
	msg := sprintf("GAP-07 [HIPAA 164.312(a)(1)] %s: attaches broad managed policy %s", [a.address, a.change.after.policy_arn])
}

wildcard("*")

wildcard(a) if endswith(a, ":*")
